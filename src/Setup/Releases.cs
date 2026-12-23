using System;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using PcCheck.Collect;
using static PcCheck.Model.Lang;

namespace PcCheck.Setup
{
    /// <summary>Откуда берутся обновления.</summary>
    internal interface IReleases
    {
        Task<Release> LatestAsync(CancellationToken stop);

        /// <summary>Скачивает архив и сверяет его отпечаток. Неверный файл на диске не остаётся.</summary>
        Task DownloadAsync(Release release, string path, IProgress<double> progress, CancellationToken stop);
    }

    /// <summary>Единственное место, где программа выходит в интернет. Только https и только серверы GitHub.</summary>
    internal sealed class Releases : IReleases, IDisposable
    {
        private const int LargestAnswer = 1024 * 1024;
        private const int MostRedirects = 5;
        private static readonly TimeSpan Silence = TimeSpan.FromSeconds(20);

        private readonly HttpClient _client;

        public Releases(HttpMessageHandler handler = null)
        {
            // Переходы проверяются здесь же, поэтому сам клиент за ними не идёт.
            _client = new HttpClient(handler ?? new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false }) { Timeout = Timeout.InfiniteTimeSpan };
            _client.DefaultRequestHeaders.UserAgent.ParseAdd(OwnProgram.Id + "/" + Release.Installed);
        }

        public async Task<Release> LatestAsync(CancellationToken stop)
        {
            using (HttpResponseMessage answer = await Ask(Release.LatestAddress, stop).ConfigureAwait(false))
            {
                if (answer.StatusCode == HttpStatusCode.NotFound) throw new IOException(T("на GitHub пока нет выпусков"));
                Check(answer);
                using (Stream body = await answer.Content.ReadAsStreamAsync().ConfigureAwait(false))
                using (var copy = new MemoryStream())
                {
                    await Copy(body, copy, LargestAnswer, null, stop).ConfigureAwait(false);
                    copy.Position = 0;
                    return Release.Read(copy);
                }
            }
        }

        public async Task DownloadAsync(Release release, string path, IProgress<double> progress, CancellationToken stop)
        {
            try
            {
                using (HttpResponseMessage answer = await Ask(release.Address, stop).ConfigureAwait(false))
                {
                    Check(answer);
                    using (Stream body = await answer.Content.ReadAsStreamAsync().ConfigureAwait(false))
                    using (var file = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None))
                        await Copy(body, file, release.Size, new Progress<long>(done => progress?.Report((double)done / release.Size)), stop).ConfigureAwait(false);
                }
                if (new FileInfo(path).Length != release.Size || FilePrint.Of(path) != release.Hash)
                    throw new InvalidDataException(T("скачанный файл не совпал с выпуском на GitHub, обновление отменено"));
            }
            catch
            {
                File.Delete(path);
                throw;
            }
        }

        private async Task<HttpResponseMessage> Ask(string address, CancellationToken stop)
        {
            var next = new Uri(address);
            for (int i = 0; i <= MostRedirects; i++)
            {
                if (!IsGitHub(next)) throw new IOException(F($"GitHub отправил на чужой адрес: {next.Host}"));
                HttpResponseMessage answer = await InTime(limit => _client.GetAsync(next, HttpCompletionOption.ResponseHeadersRead, limit), stop).ConfigureAwait(false);
                if ((int)answer.StatusCode < 300 || (int)answer.StatusCode >= 400 || answer.Headers.Location == null) return answer;
                using (answer) next = new Uri(next, answer.Headers.Location);
            }
            throw new IOException(T("GitHub слишком много раз отправил на другой адрес"));
        }

        internal static bool IsGitHub(Uri address) =>
            address.Scheme == Uri.UriSchemeHttps && address.IsDefaultPort && address.UserInfo.Length == 0
            && (address.Host == "github.com" || address.Host == "api.github.com" || address.Host.EndsWith(".githubusercontent.com", StringComparison.Ordinal));

        private static void Check(HttpResponseMessage answer)
        {
            if (!answer.IsSuccessStatusCode) throw new IOException(F($"GitHub ответил кодом {(int)answer.StatusCode}"));
        }

        private static async Task Copy(Stream from, Stream to, long most, IProgress<long> progress, CancellationToken stop)
        {
            var buffer = new byte[64 * 1024];
            long done = 0;
            while (true)
            {
                int read = await InTime(limit => from.ReadAsync(buffer, 0, buffer.Length, limit), stop).ConfigureAwait(false);
                if (read == 0) return;
                done += read;
                if (done > most) throw new InvalidDataException(T("GitHub прислал больше, чем обещал"));
                await to.WriteAsync(buffer, 0, read, stop).ConfigureAwait(false);
                progress?.Report(done);
            }
        }

        /// <summary>Ограничено молчание, а не всё скачивание: медленная сеть не повод бросать на середине.</summary>
        private static async Task<TResult> InTime<TResult>(Func<CancellationToken, Task<TResult>> work, CancellationToken stop)
        {
            using (CancellationTokenSource limit = CancellationTokenSource.CreateLinkedTokenSource(stop))
            {
                Task<TResult> task = work(limit.Token);
                // Чтение из сети в .NET Framework не замечает отмену, поэтому ждём сами.
                Task pause = Task.Delay(Silence, stop);
                if (await Task.WhenAny(task, pause).ConfigureAwait(false) == task)
                    try
                    {
                        return await task.ConfigureAwait(false);
                    }
                    catch (HttpRequestException error)
                    {
                        throw new IOException(F($"нет связи с GitHub: {error.GetBaseException().Message}"), error);
                    }
                limit.Cancel();
                // Ошибка брошенного чтения уже никому не нужна, но без этого .NET счёл бы её незамеченной.
                _ = task.ContinueWith(t => t.Exception, CancellationToken.None, TaskContinuationOptions.OnlyOnFaulted, TaskScheduler.Default);
                stop.ThrowIfCancellationRequested();
                throw new TimeoutException(F($"GitHub не ответил за отведённое время, секунд: {(int)Silence.TotalSeconds}"));
            }
        }

        public void Dispose() => _client.Dispose();
    }
}
