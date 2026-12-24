using System;
using System.Linq;
using PcCheck.Checks;
using PcCheck.Model;

namespace PcCheck.Tests
{
    /// <summary>Выдуманный компьютер: по умолчанию чистый, тест добавляет в него одну беду.</summary>
    internal static class Sample
    {
        /// <summary>Хозяин выдуманного компьютера. На снимках для других языков его зовут иначе.</summary>
        public static string Person { get; set; } = "Мария";

        public static readonly DateTime Now = new DateTime(2026, 12, 21, 20, 0, 0);

        public static Snapshot CleanPc()
        {
            var s = new Snapshot { TakenAt = Now, Elevated = true, Machine = "DOM-PC", User = Person, Windows = "Windows 11 Home 23H2 (22631)", GpuMeasured = true };
            s.Sessions.Add(new SessionFact { Id = 1, User = Person, Active = true });
            s.Processes.Add(Process(700, @"C:\Windows\System32\svchost.exe", Microsoft()));
            s.Processes.Add(Process(900, @"C:\Windows\explorer.exe", Microsoft()));
            s.Processes.Add(Process(1200, @"C:\Program Files\Google\Chrome\Application\chrome.exe", Signed("Google LLC")));
            s.Defender.Available = s.Defender.RealTime = s.Defender.ExclusionsReadable = true;
            s.Defender.LastFullScan = s.Defender.LastQuickScan = Now.AddDays(-3);
            s.Accounts.Add(new AccountFact { Name = Person, Sid = "S-1-5-21-1-1-1-1001", Enabled = true, Admin = true, PasswordRequired = true });
            s.RemoteDesktop.Port = 3389;
            s.Previous = ChangeChecks.Next(s);
            s.Previous.TakenAt = Now.AddDays(-4);
            s.Watch.Running = true;
            s.Watch.Days.Add(new WatchDay { Date = Now.Date, Watched = TimeSpan.FromHours(6), SavedAt = Now });
            return s;
        }

        public static FileFacts Microsoft() => Signed("Microsoft Windows");

        public static FileFacts Signed(string signer) => new FileFacts { Exists = true, Signature = Signature.Valid, Signer = signer };

        public static FileFacts Unsigned() => new FileFacts { Exists = true, Signature = Signature.NotSigned };

        public static ProcessFact Process(int id, string path, FileFacts file, string arguments = null)
        {
            file.Path = path;
            return new ProcessFact { Id = id, ParentId = 1, Name = Judgement.FileName(path), CommandLine = "\"" + path + "\" " + arguments, Started = Now.AddHours(-2), File = file };
        }

        public static AutostartFact Autostart(string name, string path, FileFacts file, string arguments = "", AutostartKind kind = AutostartKind.Registry)
        {
            file.Path = path;
            return new AutostartFact { Kind = kind, Name = name, Location = @"HKCU\Run", Command = "\"" + path + "\" " + arguments, Arguments = arguments, File = file };
        }

        public static CheckResult Check(this Snapshot snapshot, string id) => CheckList.All.Single(c => c.Id == id).Run(snapshot);

        public static ScanReport Report(this Snapshot snapshot) =>
            new ScanReport { Snapshot = snapshot, Seconds = 24, Results = CheckList.All.Select(c => c.Run(snapshot)).ToList() };
    }
}
