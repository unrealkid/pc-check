using System.Globalization;
using System.Windows;
using System.Windows.Automation.Peers;
using System.Windows.Media;
using PcCheck.Checks;
using PcCheck.Model;

namespace PcCheck.Ui
{
    /// <summary>Отметка осмотра: клетка со знаком. Смысл виден и по форме знака, не только по цвету.</summary>
    public sealed class Mark : FrameworkElement
    {
        public static readonly DependencyProperty LevelProperty = DependencyProperty.Register(
            nameof(Level), typeof(Level?), typeof(Mark), new FrameworkPropertyMetadata(null, FrameworkPropertyMetadataOptions.AffectsRender));

        private const double Side = 18;

        public Level? Level
        {
            get => (Level?)GetValue(LevelProperty);
            set => SetValue(LevelProperty, value);
        }

        protected override Size MeasureOverride(Size available) => new Size(Side, Side);

        protected override void OnRender(DrawingContext drawing)
        {
            string name = Level == null ? "Empty" : Level.Value.ToString();
            var ink = (Brush)FindResource(name + "Ink");
            var fill = (Brush)FindResource(name + "Fill");
            drawing.DrawRoundedRectangle(fill, new Pen(ink, Level == null ? 1 : 1.25), new Rect(0.75, 0.75, Side - 1.5, Side - 1.5), 4, 4);
            if (Level == null) return;

            var pen = new Pen(ink, 1.75) { StartLineCap = PenLineCap.Round, EndLineCap = PenLineCap.Round, LineJoin = PenLineJoin.Round };
            drawing.DrawGeometry(null, pen, Geometry.Parse(Sign(Level.Value).ToString(CultureInfo.InvariantCulture)));
        }

        protected override AutomationPeer OnCreateAutomationPeer() => new Spoken(this);

        /// <summary>Рисунок для экранного диктора: он называет уровень словом.</summary>
        private sealed class Spoken : FrameworkElementAutomationPeer
        {
            private readonly Mark _mark;

            public Spoken(Mark mark) : base(mark) => _mark = mark;

            protected override string GetNameCore() => _mark.Level == null ? "" : ReportText.LevelName(_mark.Level.Value);
            protected override AutomationControlType GetAutomationControlTypeCore() => AutomationControlType.Image;
            protected override string GetClassNameCore() => nameof(Mark);
        }

        private static string Sign(Level level)
        {
            switch (level)
            {
                case Model.Level.Danger: return "M6,6 L12,12 M12,6 L6,12";
                case Model.Level.Warning: return "M9,5 L9,10 M9,13 L9,13.01";
                case Model.Level.Info: return "M9,5 L9,5.01 M9,8 L9,13";
                case Model.Level.Skipped: return "M6,9 L12,9";
                default: return "M5.2,9.4 L7.9,12 L12.8,6.4";
            }
        }
    }
}
