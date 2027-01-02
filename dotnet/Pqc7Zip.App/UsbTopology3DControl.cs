using System.Globalization;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;
using Avalonia.Threading;

namespace Pqc7Zip.App;

public sealed record UsbVisualNode(
    string DriveRoot,
    string DeviceName,
    string UniqueId,
    string CapacityText,
    string StatusBadge,
    string StatusKind, // "open", "raid_sealed", "missing", "ready"
    int MemberIndex,
    int MemberCount);

/// <summary>
/// Real-Time 3D Animated USB & Multi-USB Quantum RAID-0 Stage Control.
/// - Dynamically renders ONLY 1 centered 3D animated USB when 1 USB is connected/active.
/// - Dynamically renders N spaced 3D animated USBs in a RAID-0 topology (linked to a rotating
///   3D Quantum RAID-0 Core with streaming stripe packets) when 2..32 USBs are connected/in RAID-0.
/// - Allocates dedicated collision-free horizontal/grid lanes with clamped MaxTextWidth labels
///   so Drive Letter, Device Name, Capacity, and Unique ID NEVER overlap at any window size.
/// </summary>
public sealed class UsbTopology3DControl : Control
{
    private readonly DispatcherTimer _timer;
    private double _phase = 0.55;
    private IReadOnlyList<UsbVisualNode> _nodes = [];

    public bool IsLightMode { get; set; } = true;
    public bool IsRaidMode { get; set; }
    public bool IsVaultOpen { get; set; }
    public string HeaderTitle { get; set; } = "LIVE 3D USB & QUANTUM RAID-0 TOPOLOGY";

    public UsbTopology3DControl()
    {
        ClipToBounds = true;
        _timer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(33) };
        _timer.Tick += (_, _) =>
        {
            _phase += 0.032;
            InvalidateVisual();
        };
    }

    public void SetNodes(IReadOnlyList<UsbVisualNode> nodes, bool isRaidMode, bool isVaultOpen, string headerTitle)
    {
        _nodes = nodes ?? [];
        IsRaidMode = isRaidMode;
        IsVaultOpen = isVaultOpen;
        HeaderTitle = headerTitle;
        InvalidateVisual();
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

    public override void Render(DrawingContext ctx)
    {
        double w = Bounds.Width;
        double h = Bounds.Height;
        if (w < 40 || h < 40) return;

        // 1. Crisp themed stage background + 3D perspective floor grid
        var bgCol = IsLightMode ? Color.FromRgb(247, 248, 253) : Color.FromRgb(15, 20, 33);
        var borderCol = IsLightMode ? Color.FromRgb(223, 227, 237) : Color.FromRgb(37, 48, 71);
        ctx.DrawRectangle(new SolidColorBrush(bgCol), new Pen(new SolidColorBrush(borderCol), 1.0), new Rect(0.5, 0.5, w - 1, h - 1), 8, 8);

        DrawPerspectiveFloor(ctx, w, h);

        // Top-left stage header pill
        var titleColor = IsLightMode ? Color.FromRgb(32, 40, 61) : Color.FromRgb(238, 242, 255);
        DrawClampedText(ctx, HeaderTitle, 11.5, FontWeight.Bold, titleColor, new Point(16, 12), w - 32, TextAlignment.Left);

        int count = _nodes.Count;
        if (count == 0)
        {
            DrawEmptyStandbyStage(ctx, w, h);
            return;
        }

        // Determine non-overlapping grid lanes based on exact connected/RAID-0 USB count:
        //   count == 1      -> 1 single centered lane (shows ONLY 1 3D USB!)
        //   count == 2..5   -> 1 row of count evenly spaced lanes
        //   count == 6..12  -> 2 rows of ceil(count / 2) lanes
        //   count == 13..32 -> up to 4 rows of 8 lanes
        int cols = count == 1 ? 1 : (count <= 5 ? count : (count <= 12 ? (int)Math.Ceiling(count / 2.0) : 8));
        int rows = (int)Math.Ceiling((double)count / cols);

        bool showRaidCore = IsRaidMode && count >= 2;
        double topReserved = showRaidCore ? 76.0 : 34.0;
        double availH = Math.Max(110.0, h - topReserved - 10.0);
        double rowH = availH / rows;
        double padX = 18.0;
        double laneW = (w - padX * 2.0) / cols;

        Point corePt = new(w * 0.5, 44.0);
        if (showRaidCore)
            DrawRotating3DRaidCore(ctx, corePt, count);

        for (int idx = 0; idx < count; idx++)
        {
            var node = _nodes[idx];
            int r = idx / cols;
            int itemsInThisRow = (r == rows - 1 && (count % cols) != 0) ? (count % cols) : cols;
            int c = idx % cols;

            // Center partial last row cleanly
            double rowStartX = padX + ((cols - itemsInThisRow) * laneW * 0.5);
            double laneLeft = rowStartX + c * laneW;
            double cx = laneLeft + laneW * 0.5;
            double rowTop = topReserved + r * rowH;

            double modelScale = rows == 1
                ? (count == 1 ? 1.12 : Math.Clamp(laneW / 250.0, 0.72, 1.0))
                : Math.Clamp(Math.Min(laneW / 210.0, rowH / 145.0), 0.44, 0.72);

            double bob = Math.Sin(_phase + idx * 0.85) * (3.5 * modelScale);
            double usbCenterY = rowTop + (rows == 1 ? rowH * 0.37 : rowH * 0.34) + bob;

            // Animated 3D RAID-0 conduit + streaming encrypted stripe pulse from Core -> USB #k
            if (showRaidCore)
            {
                DrawRaidConduitWithPulse(ctx, corePt, new Point(cx, usbCenterY - 34 * modelScale), idx, node.StatusKind);
            }

            // Draw true 3D projected rotating QUBIT VAULT USB Drive
            double yaw = Math.Sin(_phase * 0.85 + idx * 0.7) * 0.34;   // +-19.5 deg 3D yaw
            double pitch = Math.Cos(_phase * 0.65 + idx * 0.5) * 0.12; // +-7 deg 3D pitch
            Draw3DUsbDevice(ctx, cx, usbCenterY, modelScale, yaw, pitch, node);

            // Clean non-overlapping device data lines strictly bounded to [laneLeft + 6, laneLeft + laneW - 6]
            double maxTextW = Math.Max(64.0, laneW - 14.0);
            double labelTopY = usbCenterY + 46.0 * modelScale;

            var primaryCol = IsLightMode ? Color.FromRgb(32, 40, 61) : Color.FromRgb(238, 242, 255);
            var secondaryCol = IsLightMode ? Color.FromRgb(88, 102, 127) : Color.FromRgb(154, 168, 194);

            string line1 = string.IsNullOrWhiteSpace(node.CapacityText)
                ? $"{node.DriveRoot} · {node.DeviceName}"
                : $"{node.DriveRoot} · {node.DeviceName} ({node.CapacityText})";
            DrawClampedText(ctx, line1, rows == 1 ? 12.0 : 10.5, FontWeight.Bold, primaryCol,
                new Point(laneLeft + 7, labelTopY), maxTextW, TextAlignment.Center);

            string line2 = $"ID: {node.UniqueId}";
            DrawClampedText(ctx, line2, rows == 1 ? 10.8 : 9.5, FontWeight.Medium, secondaryCol,
                new Point(laneLeft + 7, labelTopY + (rows == 1 ? 17 : 14)), maxTextW, TextAlignment.Center, mono: true);

            if (rows <= 2)
            {
                DrawStatusBadge(ctx, cx, labelTopY + (rows == 1 ? 36 : 30), Math.Min(maxTextW, 190), rows == 1 ? 21 : 18, node.StatusBadge, node.StatusKind);
            }
        }
    }

    private void DrawPerspectiveFloor(DrawingContext ctx, double w, double h)
    {
        byte a = IsLightMode ? (byte)24 : (byte)34;
        var gridPen = new Pen(new SolidColorBrush(Color.FromArgb(a, 104, 58, 215)), 1.0);
        double horizon = h * 0.36;
        double vanishX = w * 0.5;

        for (int i = -5; i <= 5; i++)
        {
            double topX = vanishX + i * (w * 0.055);
            double botX = vanishX + i * (w * 0.145);
            ctx.DrawLine(gridPen, new Point(topX, horizon), new Point(botX, h));
        }
        for (int r = 1; r <= 4; r++)
        {
            double t = r / 4.0;
            double y = horizon + (h - horizon) * (t * t);
            ctx.DrawLine(gridPen, new Point(12, y), new Point(w - 12, y));
        }
    }

    private void DrawEmptyStandbyStage(DrawingContext ctx, double w, double h)
    {
        double cx = w * 0.5, cy = h * 0.48;
        double r = 34 + Math.Sin(_phase) * 3.0;
        var ringCol = IsLightMode ? Color.FromArgb(90, 104, 58, 215) : Color.FromArgb(120, 139, 92, 246);
        ctx.DrawEllipse(null, new Pen(new SolidColorBrush(ringCol), 2.0), new Point(cx, cy - 12), r, r * 0.45);

        var fg = IsLightMode ? Color.FromRgb(88, 102, 127) : Color.FromRgb(154, 168, 194);
        DrawClampedText(ctx, "0 USB Devices Connected — Plug in 1 to 32 USB drives and click Scan USBs",
            13, FontWeight.SemiBold, fg, new Point(24, cy + 20), w - 48, TextAlignment.Center);
    }

    private void DrawRotating3DRaidCore(DrawingContext ctx, Point center, int memberCount)
    {
        var accent = IsVaultOpen
            ? Color.FromRgb(16, 185, 129)
            : Color.FromRgb(104, 58, 215);

        // Rotating 3D octahedron wire-core
        (double X, double Y, double Z)[] verts =
        [
            (0, -1, 0), (0, 1, 0), (-1, 0, 0), (1, 0, 0), (0, 0, -1), (0, 0, 1),
        ];
        (int A, int B)[] edges =
        [
            (0,2),(0,3),(0,4),(0,5), (1,2),(1,3),(1,4),(1,5), (2,4),(4,3),(3,5),(5,2),
        ];

        double cosY = Math.Cos(_phase * 1.1), sinY = Math.Sin(_phase * 1.1);
        double cosX = Math.Cos(0.38), sinX = Math.Sin(0.38);
        var pts = new Point[verts.Length];
        for (int i = 0; i < verts.Length; i++)
        {
            double x1 = verts[i].X * cosY - verts[i].Z * sinY;
            double z1 = verts[i].X * sinY + verts[i].Z * cosY;
            double y2 = verts[i].Y * cosX - z1 * sinX;
            double z2 = verts[i].Y * sinX + z1 * cosX;
            double p = 3.5 / (3.5 + z2);
            pts[i] = new Point(center.X + x1 * 17 * p, center.Y + y2 * 14 * p);
        }

        var corePen = new Pen(new SolidColorBrush(accent), 1.6);
        foreach (var (a, b) in edges)
            ctx.DrawLine(corePen, pts[a], pts[b]);

        string pillText = IsVaultOpen
            ? $"QUANTUM RAID-0 ACTIVE · {memberCount}-OF-{memberCount} OPEN"
            : $"QUANTUM RAID-0 ARRAY · {memberCount}-OF-{memberCount} DRIVES";
        double pw = 250;
        var pillRect = new Rect(center.X + 26, center.Y - 12, pw, 24);
        var pillBg = IsVaultOpen
            ? (IsLightMode ? Color.FromRgb(220, 252, 231) : Color.FromRgb(16, 62, 48))
            : (IsLightMode ? Color.FromRgb(238, 233, 255) : Color.FromRgb(38, 30, 71));
        var pillFg = IsVaultOpen
            ? (IsLightMode ? Color.FromRgb(6, 95, 70) : Color.FromRgb(110, 231, 183))
            : (IsLightMode ? Color.FromRgb(83, 38, 186) : Color.FromRgb(233, 213, 255));

        ctx.DrawRectangle(new SolidColorBrush(pillBg), new Pen(new SolidColorBrush(accent), 1.2), pillRect, 12, 12);
        DrawClampedText(ctx, pillText, 10.5, FontWeight.Bold, pillFg, new Point(pillRect.X + 8, pillRect.Y + 4), pw - 16, TextAlignment.Center);
    }

    private void DrawRaidConduitWithPulse(DrawingContext ctx, Point from, Point to, int idx, string statusKind)
    {
        Color lineCol = statusKind switch
        {
            "missing" => Color.FromArgb(160, 220, 38, 38),
            "open"    => Color.FromArgb(170, 16, 185, 129),
            _         => Color.FromArgb(165, 104, 58, 215),
        };
        var pen = new Pen(new SolidColorBrush(lineCol), 1.8);
        Point mid = new((from.X + to.X) * 0.5, from.Y + (to.Y - from.Y) * 0.42);
        ctx.DrawLine(pen, from, mid);
        ctx.DrawLine(pen, mid, to);

        if (statusKind != "missing")
        {
            // Animated stripe packet pulsing along conduit (0..1)
            double t = ((_phase * 0.45) + idx * 0.31) % 1.0;
            Point pkt = t < 0.5
                ? new Point(from.X + (mid.X - from.X) * (t * 2.0), from.Y + (mid.Y - from.Y) * (t * 2.0))
                : new Point(mid.X + (to.X - mid.X) * ((t - 0.5) * 2.0), mid.Y + (to.Y - mid.Y) * ((t - 0.5) * 2.0));

            var glowCol = statusKind == "open" ? Color.FromRgb(16, 185, 129) : Color.FromRgb(124, 58, 237);
            ctx.DrawEllipse(new SolidColorBrush(Color.FromArgb(75, glowCol.R, glowCol.G, glowCol.B)), null, pkt, 7.5, 7.5);
            ctx.DrawEllipse(new SolidColorBrush(glowCol), null, pkt, 3.8, 3.8);
        }
    }

    private void Draw3DUsbDevice(DrawingContext ctx, double cx, double cy, double scale, double yaw, double pitch, UsbVisualNode node)
    {
        // True 3D box projection for USB body + metallic USB-A connector
        double cosY = Math.Cos(yaw), sinY = Math.Sin(yaw);
        double cosX = Math.Cos(pitch), sinX = Math.Sin(pitch);

        Point Proj(double x, double y, double z)
        {
            double x1 = x * cosY - z * sinY;
            double z1 = x * sinY + z * cosY;
            double y2 = y * cosX - z1 * sinX;
            double z2 = y * sinX + z1 * cosX;
            double p = 240.0 / (240.0 + z2);
            return new Point(cx + x1 * scale * p, cy + y2 * scale * p);
        }

        Color rimCol = node.StatusKind switch
        {
            "open"    => Color.FromRgb(16, 185, 129),
            "missing" => Color.FromRgb(220, 38, 38),
            "ready"   => Color.FromRgb(37, 99, 235),
            _         => Color.FromRgb(124, 58, 237),
        };

        Color frontFill = node.StatusKind == "missing"
            ? Color.FromRgb(71, 85, 105)
            : Color.FromRgb(24, 29, 45);
        Color sideFill = node.StatusKind == "missing"
            ? Color.FromRgb(51, 65, 85)
            : Color.FromRgb(39, 47, 72);

        // 1. Metallic USB-A top connector (-16..16, -42..-22, -5..5)
        DrawQuad(ctx,
            Proj(-15, -42, -4), Proj(15, -42, -4), Proj(15, -22, -4), Proj(-15, -22, -4),
            Color.FromRgb(226, 232, 240), Color.FromRgb(148, 163, 184), 1.1);
        // Connector contact holes
        DrawQuad(ctx,
            Proj(-10, -37, -4.2), Proj(-4, -37, -4.2), Proj(-4, -31, -4.2), Proj(-10, -31, -4.2),
            Color.FromRgb(30, 41, 59), Color.FromRgb(30, 41, 59), 0.5);
        DrawQuad(ctx,
            Proj(4, -37, -4.2), Proj(10, -37, -4.2), Proj(10, -31, -4.2), Proj(4, -31, -4.2),
            Color.FromRgb(30, 41, 59), Color.FromRgb(30, 41, 59), 0.5);

        // 2. 3D Side depth face of USB body (visible depending on yaw sign)
        double hw = 28.0, topY = -22.0, botY = 32.0, hz = 8.0;
        if (yaw >= 0)
        {
            DrawQuad(ctx,
                Proj(-hw, topY, -hz), Proj(-hw, topY, hz), Proj(-hw, botY, hz), Proj(-hw, botY, -hz),
                sideFill, rimCol, 1.0);
        }
        else
        {
            DrawQuad(ctx,
                Proj(hw, topY, -hz), Proj(hw, topY, hz), Proj(hw, botY, hz), Proj(hw, botY, -hz),
                sideFill, rimCol, 1.0);
        }

        // 3. Glowing LED bottom rim strip (botY..botY+5)
        DrawQuad(ctx,
            Proj(-hw, botY - 4, -hz - 0.5), Proj(hw, botY - 4, -hz - 0.5), Proj(hw, botY + 3, -hz - 0.5), Proj(-hw, botY + 3, -hz - 0.5),
            rimCol, rimCol, 1.0);

        // 4. Main 3D front face (-hw..hw, topY..botY-3, -hz)
        DrawQuad(ctx,
            Proj(-hw, topY, -hz), Proj(hw, topY, -hz), Proj(hw, botY - 3, -hz), Proj(-hw, botY - 3, -hz),
            frontFill, rimCol, 1.5);

        // 5. Emblem / index mark on front face
        Point faceCenter = Proj(0, 2, -hz - 1);
        if (node.StatusKind != "missing" && BrandAssets.GetCrowEmblemBitmap() is { } crowBmp)
        {
            double isz = 28.0 * scale;
            ctx.DrawImage(crowBmp, new Rect(faceCenter.X - isz * 0.5, faceCenter.Y - isz * 0.62, isz, isz));
        }

        string tag = node.MemberCount > 1 ? $"#{node.MemberIndex + 1}/{node.MemberCount}" : "USB";
        DrawClampedText(ctx, tag, Math.Max(8.0, 9.2 * scale), FontWeight.Bold, Colors.White,
            new Point(faceCenter.X - 24 * scale, faceCenter.Y + 11 * scale), 48 * scale, TextAlignment.Center, mono: true);
    }

    private static void DrawQuad(DrawingContext ctx, Point p0, Point p1, Point p2, Point p3, Color fill, Color stroke, double strokeW)
    {
        var geom = new StreamGeometry();
        using (var g = geom.Open())
        {
            g.BeginFigure(p0, isFilled: true);
            g.LineTo(p1);
            g.LineTo(p2);
            g.LineTo(p3);
            g.EndFigure(isClosed: true);
        }
        ctx.DrawGeometry(new SolidColorBrush(fill), new Pen(new SolidColorBrush(stroke), strokeW), geom);
    }

    private void DrawStatusBadge(DrawingContext ctx, double cx, double y, double w, double h, string text, string kind)
    {
        (Color bg, Color fg, Color bd) = kind switch
        {
            "open" => IsLightMode
                ? (Color.FromRgb(220, 252, 231), Color.FromRgb(6, 95, 70), Color.FromRgb(16, 185, 129))
                : (Color.FromRgb(16, 62, 48), Color.FromRgb(110, 231, 183), Color.FromRgb(16, 185, 129)),
            "missing" => IsLightMode
                ? (Color.FromRgb(254, 226, 226), Color.FromRgb(153, 27, 27), Color.FromRgb(220, 38, 38))
                : (Color.FromRgb(76, 20, 24), Color.FromRgb(252, 165, 165), Color.FromRgb(239, 68, 68)),
            "ready" => IsLightMode
                ? (Color.FromRgb(219, 234, 254), Color.FromRgb(30, 64, 175), Color.FromRgb(59, 130, 246))
                : (Color.FromRgb(23, 37, 84), Color.FromRgb(147, 197, 253), Color.FromRgb(59, 130, 246)),
            _ => IsLightMode
                ? (Color.FromRgb(238, 233, 255), Color.FromRgb(83, 38, 186), Color.FromRgb(124, 58, 237))
                : (Color.FromRgb(38, 30, 71), Color.FromRgb(233, 213, 255), Color.FromRgb(139, 92, 246)),
        };

        var r = new Rect(cx - w * 0.5, y, w, h);
        ctx.DrawRectangle(new SolidColorBrush(bg), new Pen(new SolidColorBrush(bd), 1.0), r, h * 0.5, h * 0.5);
        DrawClampedText(ctx, text, 9.5, FontWeight.Bold, fg, new Point(r.X + 6, r.Y + (h - 13) * 0.5), w - 12, TextAlignment.Center);
    }

    private static void DrawClampedText(
        DrawingContext ctx,
        string text,
        double sizePx,
        FontWeight weight,
        Color color,
        Point origin,
        double maxWidth,
        TextAlignment align,
        bool mono = false)
    {
        if (string.IsNullOrEmpty(text) || maxWidth <= 8) return;
        var tf = mono
            ? new Typeface("Consolas, JetBrains Mono, monospace", FontStyle.Normal, weight)
            : new Typeface(FontFamily.Default, FontStyle.Normal, weight);

        var ft = new FormattedText(
            text,
            CultureInfo.InvariantCulture,
            FlowDirection.LeftToRight,
            tf,
            sizePx,
            new SolidColorBrush(color))
        {
            MaxTextWidth = maxWidth,
            MaxLineCount = 1,
            Trimming = TextTrimming.CharacterEllipsis,
            TextAlignment = align,
        };
        ctx.DrawText(ft, origin);
    }
}
