use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, RunEvent, WindowEvent};

struct BackendState {
    port: u16,
    api_token: String,
    child: Arc<Mutex<Option<Child>>>,
}


fn kill_process_tree(child: &mut Child) {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let pid = child.id().to_string();
        let _ = Command::new("taskkill")
            .args(["/F", "/T", "/PID", &pid])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .status();
    }
    // The backend runs in its own process group: stop it together with Tor and
    // the PyInstaller child process, otherwise they would survive on macOS and Linux.
    #[cfg(unix)]
    {
        let group = format!("-{}", child.id());
        for (signal, wait_ms) in [("-TERM", 1500u64), ("-KILL", 0)] {
            let _ = Command::new("/bin/kill")
                .args([signal, "--", &group])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            thread::sleep(Duration::from_millis(wait_ms));
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// Kill any orphaned sidecar / Tor processes by image name (Windows only).
fn kill_orphan_processes() {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        for im in ["mantis-backend.exe", "mantis-backend-x86_64-pc-windows-msvc.exe", "tor.exe"] {
            let _ = Command::new("taskkill")
                .args(["/F", "/T", "/IM", im])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .creation_flags(CREATE_NO_WINDOW)
                .status();
        }
    }
}

const TRAY_ID: &str = "mantis-tray";

/// Hide and remove the tray icon so no ghost icon stays after quit.
fn remove_tray(app: &AppHandle) {
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        let _ = tray.set_visible(false);
    }
    let _ = app.remove_tray_by_id(TRAY_ID);
}

impl BackendState {
    fn wipe_and_kill_child(&self) {
        trigger_wipe_on_exit_api(self.port, &self.api_token);
        if let Ok(mut guard) = self.child.lock() {
            if let Some(mut c) = guard.take() {
                kill_process_tree(&mut c);
            }
        }
        kill_orphan_processes();
        clear_webview2_cache();
    }
}


#[cfg(target_os = "windows")]
fn clear_webview2_cache() {
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        let base = PathBuf::from(local)
            .join("world.mantis.drive")
            .join("EBWebView")
            .join("Default");
        for sub in ["Cache", "Code Cache", "GPUCache", "Session Storage"] {
            let p = base.join(sub);
            if p.exists() {
                let _ = std::fs::remove_dir_all(&p);
            }
        }
        let cookies = base.join("Network").join("Cookies");
        if cookies.is_file() {
            let _ = std::fs::remove_file(&cookies);
        }
    }
}

#[cfg(not(target_os = "windows"))]
fn clear_webview2_cache() {}

fn generate_api_token() -> String {
    let mut buf = [0u8; 32];
    getrandom::getrandom(&mut buf).expect("failed to generate random API token");
    let mut s = String::with_capacity(64);
    for b in buf {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn pick_port() -> u16 {
    for p in 18742..18792 {
        if let Ok(l) = TcpListener::bind(("127.0.0.1", p)) {
            if l.local_addr().is_ok() {
                drop(l);
                return p;
            }
        }
    }
    if let Ok(l) = TcpListener::bind("127.0.0.1:0") {
        if let Ok(addr) = l.local_addr() {
            return addr.port();
        }
    }
    18742
}

fn spawn_backend(port: u16, api_token: &str, resource_dir: Option<&std::path::Path>) -> Option<Child> {
    let port_str = port.to_string();
    let backend_exe = if cfg!(windows) { "mantis-backend.exe" } else { "mantis-backend" };
    let backend_args: Vec<String> = vec![
        "--no-window".into(),
        "--no-tray".into(),
        "--port".into(),
        port_str.clone(),
    ];
    let mut candidates: Vec<(PathBuf, Vec<String>)> = Vec::new();

    // 1. Prefer PyInstaller --onedir bundle inside Tauri resources
    if let Some(rdir) = resource_dir {
        for rel in [
            format!("resources/mantis-backend/{}", backend_exe),
            format!("mantis-backend/{}", backend_exe),
        ] {
            let p = rdir.join(rel);
            if p.is_file() {
                candidates.push((p, backend_args.clone()));
            }
        }
    }

    // 2. Check next to the Tauri executable (--onedir or legacy externalBin)
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for bin in [
                format!("resources/mantis-backend/{}", backend_exe),
                format!("mantis-backend/{}", backend_exe),
                format!("../Resources/resources/mantis-backend/{}", backend_exe),
                "mantis-backend.exe".to_string(),
                "mantis-backend".to_string(),
                "binaries/mantis-backend-x86_64-pc-windows-msvc.exe".to_string(),
                "binaries/mantis-backend-x86_64-unknown-linux-gnu".to_string(),
                "binaries/mantis-backend-aarch64-unknown-linux-gnu".to_string(),
                "binaries/mantis-backend-x86_64-apple-darwin".to_string(),
                "binaries/mantis-backend-aarch64-apple-darwin".to_string(),
                "MANTIS-backend.exe".to_string(),
            ] {
                let p = dir.join(bin);
                if p.is_file() {
                    candidates.push((p, backend_args.clone()));
                }
            }
        }
    }

    // 3. Development fallback: run mantis/mantis_desktop.py via Python
    let script_candidates = [
        PathBuf::from("mantis/mantis_desktop.py"),
        PathBuf::from("../mantis/mantis_desktop.py"),
    ];
    for sc in script_candidates {
        if sc.is_file() {
            let py = if cfg!(windows) { "python" } else { "python3" };
            candidates.push((
                PathBuf::from(py),
                vec![
                    sc.to_string_lossy().into_owned(),
                    "--no-window".into(),
                    "--no-tray".into(),
                    "--port".into(),
                    port_str.clone(),
                ],
            ));
        }
    }

    let tor_name = if cfg!(windows) { "tor.exe" } else { "tor" };
    let mut tor_roots: Vec<PathBuf> = Vec::new();
    if let Some(rdir) = resource_dir {
        tor_roots.push(rdir.to_path_buf());
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            tor_roots.push(dir.to_path_buf());
        }
    }
    let bundled_tor = tor_roots.iter().find_map(|root| {
        for rel in [
            format!("resources/tor/{}", tor_name),
            format!("tor/{}", tor_name),
            format!("../resources/tor/{}", tor_name),
            format!("../Resources/resources/tor/{}", tor_name),
        ] {
            let cand = root.join(rel);
            if cand.is_file() {
                return Some(cand);
            }
        }
        None
    });

    for (prog, args) in candidates {
        let mut cmd = Command::new(&prog);
        cmd.args(&args)
            .env("MANTIS_API_TOKEN", api_token)
            .env("MANTIS_TAURI", "1")
            .env("MANTIS_PARENT_PID", std::process::id().to_string());
        if let Some(ref tor_bin) = bundled_tor {
            cmd.env("MANTIS_TOR_BIN", tor_bin);
        }
        cmd
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }
        if let Ok(child) = cmd.spawn() {
            return Some(child);
        }
    }
    None
}

fn is_backend_ready(port: u16, api_token: &str) -> bool {
    let addr = format!("127.0.0.1:{}", port);
    let Ok(sock) = addr.parse() else {
        return false;
    };
    if let Ok(mut stream) = TcpStream::connect_timeout(&sock, Duration::from_millis(250)) {
        let _ = stream.set_read_timeout(Some(Duration::from_millis(400)));
        let req = format!(
            "GET /api/auth/state HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nX-Mantis-Token: {}\r\nConnection: close\r\n\r\n",
            port, api_token
        );
        if stream.write_all(req.as_bytes()).is_ok() {
            let mut buf = [0u8; 64];
            if let Ok(n) = stream.read(&mut buf) {
                if n > 0 {
                    let head = String::from_utf8_lossy(&buf[..n]);
                    return head.starts_with("HTTP/1.");
                }
            }
        }
    }
    false
}

fn post_local_api(port: u16, api_token: &str, path: &str) {
    let addr = format!("127.0.0.1:{}", port);
    let Ok(sock) = addr.parse() else {
        return;
    };
    if let Ok(mut stream) = TcpStream::connect_timeout(&sock, Duration::from_millis(500)) {
        let _ = stream.set_read_timeout(Some(Duration::from_millis(600)));
        let body = "{}";
        let req = format!(
            "POST {} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nX-Mantis-Token: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            path,
            port,
            api_token,
            body.len(),
            body
        );
        if stream.write_all(req.as_bytes()).is_ok() {
            let mut buf = [0u8; 128];
            let _ = stream.read(&mut buf);
        }
    }
}

fn trigger_wipe_api(port: u16, api_token: &str) {
    post_local_api(port, api_token, "/api/wipe");
}

fn trigger_wipe_on_exit_api(port: u16, api_token: &str) {
    post_local_api(port, api_token, "/api/wipe-on-exit");
}

fn show_main_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
    }
}

pub fn run() {
    let port = pick_port();
    let api_token = generate_api_token();
    let state = BackendState {
        port,
        api_token: api_token.clone(),
        child: Arc::new(Mutex::new(None)),
    };
    let child_for_exit = Arc::clone(&state.child);
    let token_for_exit = api_token.clone();
    let token_for_ready = api_token.clone();

    let app = tauri::Builder::default()
        .manage(state)
        .on_window_event(move |window, event| {
            if let WindowEvent::CloseRequested { .. } = event {
                let st = window.app_handle().state::<BackendState>();
                st.wipe_and_kill_child();
            }
        })
        .setup(move |app| {
            // Spawn Python backend (--onedir resource bundle or dev fallback)
            let res_dir = app.path().resource_dir().ok();
            let child = spawn_backend(port, &token_for_ready, res_dir.as_deref());
            if let Ok(mut guard) = app.state::<BackendState>().child.lock() {
                *guard = child;
            }

            // Build native system tray
            let show_i = MenuItem::with_id(app, "show", "Show MANTIS", true, None::<&str>)?;
            let wipe_i = MenuItem::with_id(app, "wipe", "Unmount & Wipe", true, None::<&str>)?;
            let quit_i = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show_i, &wipe_i, &quit_i])?;

            let mut tray_builder = TrayIconBuilder::with_id(TRAY_ID)
                .menu(&menu)
                .tooltip("MANTIS — Zero-Trace Virtual Drive")
                .on_menu_event(move |app, event| match event.id.as_ref() {
                    "show" => show_main_window(app),
                    "wipe" => {
                        let st = app.state::<BackendState>();
                        let p = st.port;
                        let t = st.api_token.clone();
                        thread::spawn(move || trigger_wipe_api(p, &t));
                        show_main_window(app);
                    }
                    "quit" => {
                        remove_tray(app);
                        app.state::<BackendState>().wipe_and_kill_child();
                        app.exit(0);
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        show_main_window(tray.app_handle());
                    }
                });

            if let Some(icon) = app.default_window_icon() {
                tray_builder = tray_builder.icon(icon.clone());
            }
            let _ = tray_builder.build(app);

            // Wait for local backend to become healthy, then navigate main WebView
            let handle = app.handle().clone();
            thread::spawn(move || {
                let deadline = Instant::now() + Duration::from_secs(20);
                while Instant::now() < deadline {
                    if is_backend_ready(port, &token_for_ready) {
                        break;
                    }
                    thread::sleep(Duration::from_millis(120));
                }
                if let Some(win) = handle.get_webview_window("main") {
                    if let Ok(url) = format!("http://127.0.0.1:{}/", port).parse() {
                        let _ = win.navigate(url);
                    }
                }
            });

            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error while building MANTIS Tauri application");

    app.run(move |app_handle, event| {
        if let RunEvent::Exit = event {
            remove_tray(app_handle);
            trigger_wipe_on_exit_api(port, &token_for_exit);
            if let Ok(mut guard) = child_for_exit.lock() {
                if let Some(mut c) = guard.take() {
                    kill_process_tree(&mut c);
                }
            }
            kill_orphan_processes();
            clear_webview2_cache();
        }
    });
}
