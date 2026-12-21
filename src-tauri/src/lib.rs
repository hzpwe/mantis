use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, RunEvent};

struct BackendState {
    port: u16,
    child: Arc<Mutex<Option<Child>>>,
}

impl BackendState {
    fn kill_child(&self) {
        if let Ok(mut guard) = self.child.lock() {
            if let Some(mut child) = guard.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
}

fn pick_port() -> u16 {
    if let Ok(raw) = std::env::var("MANTIS_PORT") {
        if let Ok(p) = raw.parse::<u16>() {
            if p > 0 {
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

fn spawn_backend(port: u16) -> Option<Child> {
    let port_str = port.to_string();
    let mut candidates: Vec<(PathBuf, Vec<String>)> = Vec::new();

    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for bin in ["mantis-backend.exe", "mantis-backend", "binaries/mantis-backend-x86_64-pc-windows-msvc.exe", "MANTIS-backend.exe"] {
                let p = dir.join(bin);
                if p.is_file() {
                    candidates.push((
                        p,
                        vec!["--no-window".into(), "--port".into(), port_str.clone()],
                    ));
                }
            }
        }
    }

    // Development fallback: run mantis/mantis_desktop.py via Python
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
                    "--port".into(),
                    port_str.clone(),
                ],
            ));
        }
    }

    for (prog, args) in candidates {
        let mut cmd = Command::new(&prog);
        cmd.args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        if let Ok(child) = cmd.spawn() {
            return Some(child);
        }
    }
    None
}

fn is_backend_ready(port: u16) -> bool {
    let addr = format!("127.0.0.1:{}", port);
    let Ok(sock) = addr.parse() else { return false; };
    if let Ok(mut stream) = TcpStream::connect_timeout(&sock, Duration::from_millis(250)) {
        let _ = stream.set_read_timeout(Some(Duration::from_millis(400)));
        let req = format!(
            "GET /api/auth/state HTTP/1.1
Host: 127.0.0.1:{}
Connection: close

",
            port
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

fn trigger_wipe_api(port: u16) {
    let addr = format!("127.0.0.1:{}", port);
    let Ok(sock) = addr.parse() else { return; };
    if let Ok(mut stream) = TcpStream::connect_timeout(&sock, Duration::from_millis(500)) {
        let body = "{}";
        let req = format!(
            "POST /api/wipe HTTP/1.1
Host: 127.0.0.1:{}
Content-Type: application/json
Content-Length: {}
Connection: close

{}",
            port,
            body.len(),
            body
        );
        let _ = stream.write_all(req.as_bytes());
    }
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
    let child = spawn_backend(port);
    let state = BackendState {
        port,
        child: Arc::new(Mutex::new(child)),
    };
    let child_for_exit = Arc::clone(&state.child);

    let app = tauri::Builder::default()
        .manage(state)
        .setup(move |app| {
            // Build native system tray
            let show_i = MenuItem::with_id(app, "show", "Show MANTIS", true, None::<&str>)?;
            let wipe_i = MenuItem::with_id(app, "wipe", "Unmount & Wipe", true, None::<&str>)?;
            let quit_i = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show_i, &wipe_i, &quit_i])?;

            let mut tray_builder = TrayIconBuilder::new()
                .menu(&menu)
                .tooltip("MANTIS — Zero-Trace Virtual Drive")
                .on_menu_event(move |app, event| match event.id.as_ref() {
                    "show" => show_main_window(app),
                    "wipe" => {
                        let p = app.state::<BackendState>().port;
                        thread::spawn(move || trigger_wipe_api(p));
                        show_main_window(app);
                    }
                    "quit" => {
                        app.state::<BackendState>().kill_child();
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
                    if is_backend_ready(port) {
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

    app.run(move |_app_handle, event| {
        if let RunEvent::Exit = event {
            if let Ok(mut guard) = child_for_exit.lock() {
                if let Some(mut c) = guard.take() {
                    let _ = c.kill();
                    let _ = c.wait();
                }
            }
        }
    });
}
