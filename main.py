import tkinter as tk
from ui_app import URLSecurityScannerApp
def main():
    root = tk.Tk()
    app = URLSecurityScannerApp(root)
    root.mainloop()
if __name__ == "__main__":
    main()