// Native, local companion for the left-only A14 QEMU window.
// No hotkeys, keyboard capture, phone APIs or network listeners.
using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows.Forms;

sealed class A14Panel : Form {
    readonly string root;
    readonly Process guest;
    readonly Timer timer = new Timer();
    bool positioned;
    string nextTile;
    readonly Stopwatch pending = new Stopwatch();
    readonly Stopwatch modeClick = new Stopwatch();
    string lastMode;
    readonly Color ink = Color.FromArgb(229, 234, 243);
    [StructLayout(LayoutKind.Sequential)] struct Rect { public int Left, Top, Right, Bottom; }
    [DllImport("user32.dll")] static extern bool GetWindowRect(IntPtr window, out Rect bounds);
    [DllImport("user32.dll")] static extern bool SetProcessDPIAware();
    [DllImport("user32.dll", EntryPoint="SetWindowLongPtrW")]
    static extern IntPtr SetOwner(IntPtr window, int index, IntPtr owner);

    [STAThread]
    static int Main(string[] args) {
        int pid;
        if (args.Length != 2 || !Int32.TryParse(args[1], out pid)) return 2;
        var session = new DirectoryInfo(args[0]);
        if (!session.Exists || !System.Text.RegularExpressions.Regex.IsMatch(session.Name,
            @"^qnx-serial-rpc\.[a-f0-9]{32}$") ||
            !String.Equals(session.Parent.FullName, Path.GetFullPath("tmp"), StringComparison.OrdinalIgnoreCase) ||
            (session.Attributes & FileAttributes.ReparsePoint) != 0) return 2;
        SetProcessDPIAware();
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        try {
            using (var p = Process.GetProcessById(pid)) {
                if (p.ProcessName != "qemu-system-x86_64") return 2;
                Application.Run(new A14Panel(session.FullName, p));
            }
        } catch (ArgumentException) { return 2; }
        return 0;
    }

    A14Panel(string path, Process p) {
        root = path; guest = p;
        Text = "GR86 Controls";
        FormBorderStyle = FormBorderStyle.FixedToolWindow;
        StartPosition = FormStartPosition.CenterScreen;
        AutoScaleMode = AutoScaleMode.Dpi;
        AutoScaleDimensions = new SizeF(96, 96);
        BackColor = Color.FromArgb(21, 25, 34);
        ForeColor = ink;
        Font = new Font("Segoe UI", 10);
        ClientSize = new Size(228, 280);
        DoubleBuffered = true;
        Padding = new Padding(12);
        var home = Key("Home", 12, 12, 98, 50, delegate { Press("HOME"); });
        home.BackColor = Color.FromArgb(17, 93, 159);
        home.Font = new Font("Segoe UI Semibold", 11);
        Key("Back", 118, 12, 98, 50, delegate { Press("BACK"); });
        var titles = new [] { "Phone", "Apps", "Radio", "Media", "Settings" };
        for (int i=0; i<titles.Length; ++i) {
            string name = titles[i];
            Key(name, 12 + 106*(i%2), 76 + 50*(i/2), i==4 ? 204 : 98, 42,
                delegate { Press(name.ToUpperInvariant()); });
        }
        Key("Factory", 12, 226, 98, 42, delegate { Press("FACTORY"); });
        Key("Dealer", 118, 226, 98, 42, delegate { Press("DEALER"); });
        timer.Interval = 120;
        timer.Tick += delegate { RefreshState(); };
        Shown += delegate { RefreshState(); timer.Start(); };
        FormClosed += delegate { timer.Dispose(); };
    }

    Button Key(string title, int x, int y, int w, int h, EventHandler action) {
        var b = new Button { Text=title, TabStop=true, FlatStyle=FlatStyle.Flat,
            BackColor=Color.FromArgb(46,54,69), ForeColor=ink, Cursor=Cursors.Hand };
        b.FlatAppearance.BorderSize=0;
        b.FlatAppearance.MouseOverBackColor=title=="Home" ? Color.FromArgb(21,103,173) : Color.FromArgb(54,63,81);
        b.FlatAppearance.MouseDownBackColor=title=="Home" ? Color.FromArgb(14,82,142) : Color.FromArgb(38,44,58);
        b.SetBounds(x,y,w,h);
        b.Click += action;
        Controls.Add(b);
        return b;
    }

    bool Send(string route, string command) {
        string temp=Path.Combine(root, route, "ui-"+Guid.NewGuid().ToString("N"));
        try {
            File.WriteAllText(temp, command, Encoding.ASCII);
            File.Move(temp,Path.Combine(root,route,"tap"));
            return true;
        } catch (IOException) {
            try { File.Delete(temp); } catch (IOException) { }
        } catch (UnauthorizedAccessException) { }
        return false;
    }

    void Press(string command) {
        nextTile=null;
        if (File.Exists(Path.Combine(root,"navigation","tap")) ||
            File.Exists(Path.Combine(root,"panel","tap"))) return;
        string state=ReadState("panel");
        if (state!="ready" && state!="consumed") return;
        if (command=="FACTORY" || command=="DEALER") {
            if (lastMode==command && modeClick.IsRunning &&
                    modeClick.ElapsedMilliseconds<=SystemInformation.DoubleClickTime) return;
            if (Send("panel",command)) {
                modeClick.Restart();
                lastMode=command;
            }
            return;
        }
        string page=ReadState("navigation");
        if (command=="BACK" && (page=="factory" || page=="dealer")) {
            Send("navigation",page.ToUpperInvariant()+"_EXIT");
            return;
        }
        if (command=="BACK" && (page=="close" || page=="back")) {
            Send("navigation","BACK");
            return;
        }
        if (page=="home" && command!="HOME") {
            if (command!="BACK") Send("navigation",command);
            return;
        }
        if (!Send("panel","HOME")) return;
        if (command!="HOME" && command!="BACK") {
            nextTile=command;
            pending.Restart();
        }
    }

    string ReadState(string route) {
        try {
            using (var stream = File.Open(Path.Combine(root,route,"state"),FileMode.Open,
                       FileAccess.Read,FileShare.ReadWrite | FileShare.Delete))
            using (var text = new StreamReader(stream, Encoding.ASCII))
                return stream.Length>60 ? "" : text.ReadToEnd().Trim();
        } catch (IOException) { return ""; }
          catch (UnauthorizedAccessException) { return ""; }
    }

    void RefreshState() {
        if (guest.HasExited) { Close(); return; }
        if (!positioned) {
            guest.Refresh();
            Rect r;
            if (GetWindowRect(guest.MainWindowHandle,out r) && r.Right-r.Left>200) {
                var area=Screen.FromHandle(guest.MainWindowHandle).WorkingArea;
                int x = r.Right+8+Width<=area.Right ? r.Right+8 : r.Left-8-Width;
                if (x<area.Left) x=area.Right-Width-12;
                Location = new Point(Math.Max(area.Left,x),
                            Math.Max(area.Top,Math.Min(area.Bottom-Height,r.Top+10)));
                // An owned window stays above its emulator, without floating
                // over unrelated applications. Reposition only once.
                SetOwner(Handle,-8,guest.MainWindowHandle);
                BringToFront();
                positioned=true;
            }
        }
        string state=ReadState("panel");
        if (state=="closed") { Close(); return; }
        if (nextTile==null) return;
        // Expiration only cancels a stale click. The screen match, verified
        // again by QEMU before input, is the sole condition for a tile tap.
        if (pending.Elapsed > TimeSpan.FromSeconds(5)) { nextTile=null; return; }
        if (state=="consumed" && ReadState("navigation")=="home") {
            Send("navigation",nextTile);
            nextTile=null;
        }
    }
}
