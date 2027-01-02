using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;
using Avalonia.Threading;

namespace Pqc7Zip.App;

/// <summary>
/// Clean Monochrome 3D Post-Quantum Wireframe Lattice Canvas for the 3D USB Vault Login Gate.
/// </summary>
public sealed class Lattice3DControl : Control
{
    private static readonly (double X, double Y, double Z)[] Vertices;
    private static readonly (int A, int B)[] Edges;

    private readonly DispatcherTimer _timer;
    private double _angle = 0.35;
    public bool IsLightMode { get; set; }
    public bool IsDeniedState { get; set; }

    static Lattice3DControl()
    {
        double phi = (1.0 + Math.Sqrt(5.0)) / 2.0;
        var v = new List<(double X, double Y, double Z)>
        {
            (-1, phi, 0), (1, phi, 0), (-1, -phi, 0), (1, -phi, 0),
            (0, -1, phi), (0, 1, phi), (0, -1, -phi), (0, 1, -phi),
            (phi, 0, -1), (phi, 0, 1), (-phi, 0, -1), (-phi, 0, 1),
        };
        foreach (double sx in new[] { -0.6, 0.6 })
            foreach (double sy in new[] { -0.6, 0.6 })
                foreach (double sz in new[] { -0.6, 0.6 })
                    v.Add((sx, sy, sz));
        Vertices = v.ToArray();

        var e = new List<(int, int)>();
        for (int i = 0; i < Vertices.Length; i++)
        {
            for (int j = i + 1; j < Vertices.Length; j++)
            {
                double dx = Vertices[i].X - Vertices[j].X;
                double dy = Vertices[i].Y - Vertices[j].Y;
                double dz = Vertices[i].Z - Vertices[j].Z;
                if (Math.Sqrt(dx * dx + dy * dy + dz * dz) < 2.05)
                    e.Add((i, j));
            }
        }
        Edges = e.ToArray();
    }

    public Lattice3DControl()
    {
        IsHitTestVisible = false;
        _timer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(33) };
        _timer.Tick += (_, _) =>
        {
            _angle += 0.016;
            InvalidateVisual();
        };
    }

    public void StopAnimation() => _timer.Stop();

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        _timer.Start();
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        _timer.Stop();
        base.OnDetachedFromVisualTree(e);
    }

    public override void Render(DrawingContext context)
    {
        double w = Bounds.Width;
        double h = Bounds.Height;
        if (w < 10 || h < 10) return;

        double cx = w * 0.5;
        double cy = h * 0.5;
        double scale = Math.Min(w, h) * 0.22;

        double ax = _angle * 0.65;
        double ay = _angle * 0.88;
        double cosX = Math.Cos(ax), sinX = Math.Sin(ax);
        double cosY = Math.Cos(ay), sinY = Math.Sin(ay);

        byte r = IsDeniedState ? (byte)185 : (IsLightMode ? (byte)100 : (byte)148);
        byte g = IsDeniedState ? (byte)28  : (IsLightMode ? (byte)116 : (byte)163);
        byte b = IsDeniedState ? (byte)28  : (IsLightMode ? (byte)139 : (byte)184);

        var proj = new (double Px, double Py, double Z, double Persp)[Vertices.Length];
        for (int i = 0; i < Vertices.Length; i++)
        {
            var (vx, vy, vz) = Vertices[i];
            double x1 = vx * cosY - vz * sinY;
            double z1 = vx * sinY + vz * cosY;
            double y2 = vy * cosX - z1 * sinX;
            double z2 = vy * sinX + z1 * cosX;
            double persp = 4.3 / (4.3 + z2);
            proj[i] = (cx + x1 * scale * persp, cy + y2 * scale * persp, z2, persp);
        }

        foreach (var (i, j) in Edges)
        {
            var p1 = proj[i];
            var p2 = proj[j];
            byte alpha = (byte)Math.Clamp((int)((0.25 - (p1.Z + p2.Z) * 0.05) * 255), 14, 78);
            var pen = new Pen(new SolidColorBrush(Color.FromArgb(alpha, r, g, b)), 1.0);
            context.DrawLine(pen, new Point(p1.Px, p1.Py), new Point(p2.Px, p2.Py));
        }

        foreach (var (px, py, pz, persp) in proj)
        {
            double rad = Math.Clamp(2.2 * persp, 1.3, 3.4);
            byte alpha = (byte)Math.Clamp((int)((0.48 - pz * 0.09) * 255), 36, 150);
            var brush = new SolidColorBrush(Color.FromArgb(alpha, r, g, b));
            context.DrawEllipse(brush, null, new Point(px, py), rad, rad);
        }
    }
}
