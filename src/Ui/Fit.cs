using System;
using System.Windows;

namespace PcCheck.Ui
{
    /// <summary>Держит окно в пределах экрана: на небольшом ноутбуке с увеличенным масштабом места вдвое меньше, чем на большом.</summary>
    internal static class Fit
    {
        public static void ToScreen(Window window) => To(window, SystemParameters.WorkArea.Size);

        internal static void To(Window window, Size room)
        {
            window.MinHeight = Math.Min(window.MinHeight, room.Height);
            window.MinWidth = Math.Min(window.MinWidth, room.Width);
            window.Width = Math.Min(window.Width, room.Width);
            // Окно, которое само подбирает высоту, дальше экрана не растёт: лишнее прокручивается внутри.
            if (window.SizeToContent == SizeToContent.Height) window.MaxHeight = room.Height;
            else window.Height = Math.Min(window.Height, room.Height);
        }
    }
}
