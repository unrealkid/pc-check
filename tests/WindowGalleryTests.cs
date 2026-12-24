using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Media;
using PcCheck.Checks;
using PcCheck.Model;
using PcCheck.Setup;
using PcCheck.Ui;
using Xunit;

namespace PcCheck.Tests
{
    /// <summary>
    /// Все окна на одном языке: ни одна надпись не должна обрезаться. Язык берётся из переменной PCCHECK_LANGUAGE,
    /// потому что названия проверок складываются один раз и за один запуск проверяется один язык.
    /// </summary>
    public partial class WindowTests
    {
        /// <summary>Столько места остаётся от экрана 1366 на 768 при масштабе 150 %.</summary>
        private static readonly Size SmallScreen = new Size(911, 472);

        private static void Gallery()
        {
            string asked = Environment.GetEnvironmentVariable("PCCHECK_LANGUAGE");
            if (string.IsNullOrEmpty(asked)) asked = Lang.Source;
            else if (asked != Lang.Source) Sample.Person = "Anna";
            Lang.Use(asked);
            string name = "lang-" + asked + "-";
            var cut = new List<string>();
            void Look(Window window, string part, double scale = 1)
            {
                Shoot(window, name + part, scale);
                cut.AddRange(Cut((FrameworkElement)window.Content).Select(t => part + ": " + t));
            }

            void LookSmall(Window window, string part)
            {
                Fit.To(window, SmallScreen);
                Look(window, part + "-tight");
                Assert.True(window.ActualHeight < SmallScreen.Height + 1 && window.ActualWidth < SmallScreen.Width + 1, $"{part}: окно {window.ActualWidth} на {window.ActualHeight} не помещается на небольшой экран");
            }

            try
            {
                Window(true, 1120, 760, w => Look(w, "start"));
                Window(false, 1120, 760, w => LookSmall(w, "start"));
                Window(false, 880, 600, w =>
                {
                    Look(w, "start-small");
                    Finish(w, Troubled(false));
                    Look(w, "report-small");
                });
                Window(true, 1120, 860, w =>
                {
                    Finish(w, Troubled(true));
                    Look(w, "report", 2);
                    foreach (CellGroup group in w.State.Groups)
                    {
                        w.State.Open(group.Cells[0]);
                        foreach (CheckRow row in w.State.Rows) row.IsOpen = true;
                        Look(w, "section-" + w.State.Groups.ToList().IndexOf(group));
                    }
                });
                Window(true, 1120, 860, w =>
                {
                    w.State.Begin();
                    foreach (CheckResult r in Troubled(true).Report().Results.Take(19)) w.State.Accept(r);
                    Look(w, "running");
                });

                foreach (bool on in new[] { false, true })
                    Panel(new FakeWatch { IsRunning = on }, on, name + "watch", w => Look(w, on ? "watch-on" : "watch-off"));
                Panel(Alarmed(), true, name + "watch", w =>
                {
                    Look(w, "watch-strange");
                    LookSmall(w, "watch-strange");
                });
                foreach (AskWindow question in new[] { AskWindow.OfflineScan() })
                {
                    Place(question);
                    question.Show();
                    Look(question, "question");
                    LookSmall(question, "question");
                    question.Close();
                }
                PastPanel(() => Task.FromResult(Lived()), name + "past", w =>
                {
                    Settle(() => w.State.IsReady);
                    Look(w, "past", 2);
                    w.Width = w.MinWidth;
                    Look(w, "past-narrow");
                });
                var settings = new SettingsWindow(new Collect.Settings(System.IO.Path.GetTempPath()), new FakeWatch(), new UpdateState(new FakeReleases()), true, () => { });
                Place(settings);
                settings.Show();
                Look(settings, "settings");
                LookSmall(settings, "settings");
                settings.Close();

                Steps(new FakeSetup(), SetupTask.Install, w => w.InstallButton, (w, part) => Look(w, "setup" + part, part == "" ? 2 : 1));
                Steps(new FakeSetup { Installed = new Version(2, 0, 0) }, SetupTask.Remove, w => w.RemoveButton, (w, part) => Look(w, "remove" + part));

                var updates = new UpdateState(new FakeReleases { Tag = "v9.8.7" }, _ => { });
                var window = new MainWindow(false, false, new FakeWatch(), updates: updates) { Width = 880, Height = 600, ShowInTaskbar = false };
                Place(window);
                window.Show();
                updates.Look();
                Settle(() => updates.IsFound);
                Look(window, "new-version");
                window.Close();
            }
            finally
            {
                Lang.Use(Lang.Source);
                Sample.Person = "Мария";
            }
            Assert.True(cut.Count == 0, asked + "\n" + string.Join("\n", cut.Distinct()));
        }

        private static void Steps(FakeSetup work, SetupTask task, Func<SetupWindow, Button> start, Action<SetupWindow, string> look)
        {
            SetupWindow window = Setup(work, task);
            window.LanguageList.SelectedItem = window.State.Languages.First(l => l.Code == Lang.Code);
            look(window, "");
            Fit.To(window, SmallScreen);
            look(window, "-tight");
            Assert.True(window.ActualHeight < SmallScreen.Height + 1);
            Click(start(window));
            Settle(() => window.State.IsDone);
            look(window, "-done");
            window.Close();
        }

        /// <summary>Надписи, которым не хватило места: обрезанные краем и сокращённые многоточием.</summary>
        private static IEnumerable<string> Cut(FrameworkElement content)
        {
            foreach (TextBlock text in Descendants(content).OfType<TextBlock>().Where(t => t.IsVisible && t.ActualWidth > 0 && !string.IsNullOrWhiteSpace(t.Text)))
            {
                Rect place = text.TransformToAncestor(content).TransformBounds(new Rect(text.RenderSize));
                ScrollViewer scroll = Ancestors(text).OfType<ScrollViewer>().FirstOrDefault();
                bool outside = scroll == null ? place.Bottom > content.ActualHeight + 1 : false;
                if (place.Right > content.ActualWidth + 1 || outside || LayoutInformation.GetLayoutClip(text) != null) yield return "обрезано: " + text.Text;
                else if (text.TextWrapping == TextWrapping.NoWrap && Natural(text) > text.ActualWidth + 1 && !IsEvidence(text)) yield return "сокращено: " + text.Text;
            }
        }

        private static double Natural(TextBlock text)
        {
            var whole = new FormattedText(text.Text, Lang.Culture, text.FlowDirection, new Typeface(text.FontFamily, text.FontStyle, text.FontWeight, text.FontStretch), text.FontSize, Brushes.Black, 1);
            return whole.WidthIncludingTrailingWhitespace;
        }

        /// <summary>Пути и имена чужих программ бывают любой длины, их сокращать можно.</summary>
        private static bool IsEvidence(TextBlock text) => text.Text.IndexOf('\\') >= 0;

        private static IEnumerable<DependencyObject> Ancestors(DependencyObject item)
        {
            for (item = VisualTreeHelper.GetParent(item); item != null; item = VisualTreeHelper.GetParent(item)) yield return item;
        }
    }
}
