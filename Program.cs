using System;
using System.Security.Cryptography;
using System.Text;

namespace AesCtrLab
{
    /// <summary>
    /// AES у режимі CTR (Counter mode).
    ///
    /// .NET не має вбудованого CipherMode.CTR, тому режим реалізовано вручну:
    /// AES у режимі ECB (без доповнення) використовується лише як блокова функція E_K,
    /// якою шифрується лічильник (nonce || counter). Отриманий ключовий потік
    /// XOR-иться з відкритим текстом. Розшифрування — та сама операція.
    ///
    ///   C_i = P_i XOR E_K(CTR_i),   CTR_{i+1} = CTR_i + 1 (mod 2^128)
    ///   P_i = C_i XOR E_K(CTR_i)
    /// </summary>
    public static class AesCtr
    {
        private const int BlockSize = 16; // 128 біт

        /// <summary>Зашифрування / розшифрування в режимі CTR (операції однакові).</summary>
        public static byte[] Transform(byte[] input, byte[] key, byte[] initialCounter)
        {
            if (initialCounter.Length != BlockSize)
                throw new ArgumentException("Початковий лічильник має бути 16 байт.");

            using Aes aesObject = Aes.Create();
            aesObject.Key = key;
            // Режим CTR будується поверх ECB: ECB тут — лише "сире" шифрування одного блоку лічильника.
            aesObject.Mode = CipherMode.ECB;
            aesObject.Padding = PaddingMode.None; // CTR — потоковий режим, доповнення не потрібне

            using ICryptoTransform blockCipher = aesObject.CreateEncryptor();

            byte[] counter = (byte[])initialCounter.Clone();
            byte[] keystream = new byte[BlockSize];
            byte[] output = new byte[input.Length];

            for (int offset = 0; offset < input.Length; offset += BlockSize)
            {
                // keystream = E_K(counter)
                blockCipher.TransformBlock(counter, 0, BlockSize, keystream, 0);

                int n = Math.Min(BlockSize, input.Length - offset);
                for (int i = 0; i < n; i++)
                    output[offset + i] = (byte)(input[offset + i] ^ keystream[i]);

                IncrementCounter(counter);
            }

            return output;
        }

        public static byte[] Encrypt(byte[] plain, byte[] key, byte[] iv) => Transform(plain, key, iv);
        public static byte[] Decrypt(byte[] cipher, byte[] key, byte[] iv) => Transform(cipher, key, iv);

        /// <summary>Збільшує 128-бітний лічильник на 1 (big-endian).</summary>
        private static void IncrementCounter(byte[] counter)
        {
            for (int i = counter.Length - 1; i >= 0; i--)
            {
                if (++counter[i] != 0) break; // якщо не було переповнення байта — готово
            }
        }
    }

    internal static class Program
    {
        private static int Main(string[] args)
        {
            Console.OutputEncoding = Encoding.UTF8;

            // 1. Перевірка на офіційному тестовому векторі NIST SP 800-38A (F.5.1, CTR-AES128.Encrypt)
            bool nistOk = RunNistTest();

            // 2. Демонстрація на довільному тексті
            string original = args.Length > 0
                ? string.Join(" ", args)
                : "Привіт! Це лабораторна робота: AES у режимі CTR.";

            byte[] key = RandomNumberGenerator.GetBytes(32); // AES-256
            byte[] iv = RandomNumberGenerator.GetBytes(16);  // початковий лічильник (nonce), унікальний для кожного повідомлення

            byte[] plainBytes = Encoding.UTF8.GetBytes(original);
            byte[] cipherBytes = AesCtr.Encrypt(plainBytes, key, iv);
            string decrypted = Encoding.UTF8.GetString(AesCtr.Decrypt(cipherBytes, key, iv));

            Console.WriteLine();
            Console.WriteLine("=== Демонстрація AES-256-CTR ===");
            Console.WriteLine($"Режим:            CTR (поверх AES-ECB як блокової функції)");
            Console.WriteLine($"Ключ (Base64):    {Convert.ToBase64String(key)}");
            Console.WriteLine($"IV/лічильник:     {Convert.ToBase64String(iv)}");
            Console.WriteLine($"Оригінал:         {original}");
            Console.WriteLine($"Шифротекст (B64): {Convert.ToBase64String(cipherBytes)}");
            Console.WriteLine($"Розшифровано:     {decrypted}");

            bool roundTripOk = decrypted == original && cipherBytes.Length == plainBytes.Length;
            Console.WriteLine($"Збігається з оригіналом: {(roundTripOk ? "ТАК" : "НІ")}");

            return nistOk && roundTripOk ? 0 : 1;
        }

        private static bool RunNistTest()
        {
            byte[] key = Convert.FromHexString("2b7e151628aed2a6abf7158809cf4f3c");
            byte[] counter = Convert.FromHexString("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
            byte[] plain = Convert.FromHexString(
                "6bc1bee22e409f96e93d7e117393172a" +
                "ae2d8a571e03ac9c9eb76fac45af8e51" +
                "30c81c46a35ce411e5fbc1191a0a52ef" +
                "f69f2445df4f9b17ad2b417be66c3710");
            byte[] expected = Convert.FromHexString(
                "874d6191b620e3261bef6864990db6ce" +
                "9806f66b7970fdff8617187bb9fffdff" +
                "5ae4df3edbd5d35e5b4f09020db03eab" +
                "1e031dda2fbe03d1792170a0f3009cee");

            byte[] actual = AesCtr.Encrypt(plain, key, counter);
            byte[] back = AesCtr.Decrypt(actual, key, counter);

            bool ok = actual.AsSpan().SequenceEqual(expected) && back.AsSpan().SequenceEqual(plain);
            Console.WriteLine("=== Тест NIST SP 800-38A F.5.1 (CTR-AES128) ===");
            Console.WriteLine($"Отримано:  {Convert.ToHexString(actual).ToLowerInvariant()}");
            Console.WriteLine($"Очікувано: {Convert.ToHexString(expected).ToLowerInvariant()}");
            Console.WriteLine($"Результат: {(ok ? "ПРОЙДЕНО" : "ПОМИЛКА")}");
            return ok;
        }
    }
}
