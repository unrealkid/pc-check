using System;
using System.Collections.Generic;
using System.Linq;
using System.Management;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32;
using PcCheck.Collect;
using PcCheck.Model;
using Xunit;

namespace PcCheck.Tests
{
    /// <summary>То, что Windows не дала прочитать, не должно выглядеть чистым.</summary>
    public class ClosedRuleTests
    {
        [Theory]
        [InlineData("restrictions", true)]
        [InlineData("proxy", true)]
        [InlineData("run-dialog", true)]
        [InlineData("hosts", false)]
        [InlineData("firewall", false)]
        public void Closed_settings_leave_a_gap_only_where_they_matter(string check, bool gap)
        {
            Snapshot s = Sample.CleanPc();
            Assert.Equal(Level.Ok, s.Check(check).Level);
            s.Settings.Closed.Add(@"SOFTWARE\Закрыто");
            CheckResult result = s.Check(check);
            Assert.Equal(gap ? Level.Skipped : Level.Ok, result.Level);
            Assert.Equal(gap, (result.Gap ?? "").Contains(@"SOFTWARE\Закрыто"));
        }

        [Fact]
        public void Closed_service_is_named_in_every_check_that_reads_services()
        {
            Snapshot s = Sample.CleanPc();
            var closed = new ClosedPlaces();
            closed.NoteIn(s, "services");
            Assert.Equal(Level.Ok, s.Check("services").Level);
            closed.Add("Tainaya");
            closed.Add("tainaya");
            closed.NoteIn(s, "services");
            Assert.All(new[] { "services", "miner-programs", "remote-tools" }, id =>
            {
                CheckResult result = s.Check(id);
                Assert.Equal(Level.Skipped, result.Level);
                Assert.Contains("Windows не дала прочитать: Tainaya", result.Gap);
                Assert.DoesNotContain("tainaya", result.Gap);
            });
        }
    }

    /// <summary>То же на настоящей Windows, где идут тесты.</summary>
    public class ClosedCollectTests
    {
        [Fact]
        public void Closed_registry_key_is_told_from_a_missing_one()
        {
            string path = @"Software\PcCheck-test-" + Guid.NewGuid().ToString("N");
            var closed = new List<string>();
            using (RegistryKey key = Registry.CurrentUser.CreateSubKey(path))
            {
                try
                {
                    using (RegistryKey open = Hives.Open(Registry.CurrentUser, path, closed.Add)) Assert.NotNull(open);
                    Assert.Null(Hives.Open(Registry.CurrentUser, path + "-нет", closed.Add));
                    Assert.Empty(closed);

                    var ban = new RegistryAccessRule(WindowsIdentity.GetCurrent().User, RegistryRights.QueryValues, AccessControlType.Deny);
                    RegistrySecurity rights = key.GetAccessControl();
                    rights.AddAccessRule(ban);
                    key.SetAccessControl(rights);
                    Assert.Null(Hives.Open(Registry.CurrentUser, path, closed.Add));
                    Assert.Equal(new[] { path }, closed);

                    rights.RemoveAccessRule(ban);
                    key.SetAccessControl(rights);
                }
                finally
                {
                    Registry.CurrentUser.DeleteSubKeyTree(path, false);
                }
            }
        }

        [Fact]
        public void Every_enabled_service_is_either_shown_or_named_as_closed()
        {
            var snapshot = new Snapshot();
            ServiceCollector.Services(snapshot, new FileInspector());
            var shown = new HashSet<string>(snapshot.Services.Select(s => s.Location), StringComparer.OrdinalIgnoreCase);
            List<string> enabled = Wmi.Query("SELECT Name, StartMode, State FROM Win32_Service")
                .Where(r => (r["StartMode"] as string) != "Disabled" || (r["State"] as string) == "Running").Select(r => r["Name"] as string).ToList();
            Assert.NotEmpty(enabled);
            // Служба пользователя может появиться между двумя чтениями, у таких в конце имени номер сеанса.
            Assert.DoesNotContain(enabled, name => !shown.Contains(name) && !snapshot.Closed.ContainsKey(name) && !name.Contains("_"));
            Assert.Equal(!snapshot.Closed.IsEmpty, snapshot.Partial.ContainsKey("services"));
        }

        [Fact]
        public void Closed_substitution_records_are_named()
        {
            const string path = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
            var closed = new List<string>();
            using (RegistryKey list = Hives.OpenMachine(path))
                foreach (string name in list.GetSubKeyNames()) Hives.Open(list, name, closed.Add)?.Dispose();
            var snapshot = new Snapshot();
            ServiceCollector.Hijacks(snapshot, new FileInspector());
            snapshot.Partial.TryGetValue("hijacks", out string gap);
            if (closed.Count == 0) Assert.Null(gap);
            else Assert.Contains(closed[0], gap);
        }
    }
}
