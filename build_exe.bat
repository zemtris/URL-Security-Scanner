@echo off
cd /d "%~dp0"
py -m PyInstaller --noconsole --onefile --name "URLSecurityScanner" --hidden-import="keyring.backends.Windows" main.py
echo Build completed! Check the 'dist' folder for URLSecurityScanner.exe
pause