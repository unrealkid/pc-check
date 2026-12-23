using System;

namespace PcCheck.Model
{
    /// <summary>
    /// По чему пункт узнают в следующий раз и что при этом не должно измениться. Есть только у постоянных вещей: файла,
    /// записи автозапуска, исключения. У событий, команд и удалённого доступа его нет: каждый новый случай важен сам по себе.
    /// </summary>
    public sealed class Identity
    {
        public Identity(string subject, params string[] same)
        {
            Subject = subject;
            Same = same;
        }

        public string Subject { get; }
        public string[] Same { get; }

        /// <summary>Чьё содержимое должно остаться прежним.</summary>
        public string[] Files { get; set; } = new string[0];

        /// <summary>Файл, который Защитник считает вредным, не открывать: он может тут же удалить его. Сравниваются размер и время изменения.</summary>
        public bool WithoutOpening { get; set; }
    }

    /// <summary>Отметка «Я это знаю».</summary>
    public sealed class KnownMark
    {
        public DateTime When { get; set; }
        public string Check { get; set; }
        public string Title { get; set; }

        /// <summary>Отпечатки. Сами команды не хранятся: в них бывают пароли.</summary>
        public string Subject { get; set; }
        public string Same { get; set; }
        public string Files { get; set; }

        /// <summary>Сделана при полной проверке: снять её может только администратор.</summary>
        public bool Full { get; set; }
    }
}
