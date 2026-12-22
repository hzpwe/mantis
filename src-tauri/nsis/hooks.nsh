; MANTIS NSIS installer hooks (Tauri v2 bundle.windows.nsis.installerHooks)
; Kill every running MANTIS process before install / uninstall so no
; mantis-backend.exe, tor.exe or tray icon survives. Non-zero exit codes
; (process not running) are ignored.

!macro MANTIS_KILL_ALL
  DetailPrint "Stopping running MANTIS processes..."
  nsExec::ExecToLog 'taskkill /F /T /IM MANTIS.exe'
  Pop $0
  nsExec::ExecToLog 'taskkill /F /T /IM mantis-backend.exe'
  Pop $0
  nsExec::ExecToLog 'taskkill /F /T /IM mantis-backend-x86_64-pc-windows-msvc.exe'
  Pop $0
  nsExec::ExecToLog 'taskkill /F /T /IM tor.exe'
  Pop $0
  Sleep 800
!macroend

!macro NSIS_HOOK_PREINSTALL
  !insertmacro MANTIS_KILL_ALL
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  !insertmacro MANTIS_KILL_ALL
!macroend
