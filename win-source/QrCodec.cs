using System.Drawing.Imaging;
using System.Runtime.InteropServices;
using QRCoder;
using ZXing;
using ZXing.Common;

namespace SecureMsgWin;

public static class QrCodec
{
    public static Bitmap Generate(string text, int pixelsPerModule = 8)
    {
        using var gen = new QRCodeGenerator();
        using var data = gen.CreateQrCode(text, QRCodeGenerator.ECCLevel.M);
        using var qr = new QRCode(data);
        return qr.GetGraphic(pixelsPerModule, Color.Black, Color.White, true);
    }

    /// <summary>从位图里识别二维码，失败返回 null。</summary>
    public static string? Decode(Bitmap bmp)
    {
        try
        {
            var rect = new Rectangle(0, 0, bmp.Width, bmp.Height);
            var data = bmp.LockBits(rect, ImageLockMode.ReadOnly, PixelFormat.Format32bppArgb);
            try
            {
                var stride = data.Stride;
                var rowBytes = bmp.Width * 4;
                var bytes = new byte[rowBytes * bmp.Height];
                for (var y = 0; y < bmp.Height; y++)
                {
                    Marshal.Copy(IntPtr.Add(data.Scan0, y * stride), bytes, y * rowBytes, rowBytes);
                }

                var source = new RGBLuminanceSource(
                    bytes, bmp.Width, bmp.Height,
                    RGBLuminanceSource.BitmapFormat.BGRA32);

                var reader = new BarcodeReaderGeneric
                {
                    Options = new DecodingOptions
                    {
                        PossibleFormats = new List<BarcodeFormat> { BarcodeFormat.QR_CODE },
                        TryHarder = true
                    }
                };
                return reader.Decode(source)?.Text;
            }
            finally
            {
                bmp.UnlockBits(data);
            }
        }
        catch
        {
            return null;
        }
    }
}
