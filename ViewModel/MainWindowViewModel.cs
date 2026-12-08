using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using System.Security.Cryptography;
using System.IO;
using System.Diagnostics;
using CommunityToolkit.Mvvm.ComponentModel;
using CommLibrary;
using Microsoft.Extensions.DependencyInjection;
using UC_FileEncryption;
using CommLibrary.Enum;
using System.Numerics;

namespace UtilityManager.ViewModel
{
    public partial class MainWindowViewModel : ObservableObject
    {
        private readonly IServiceProvider _srProvider;
        private readonly IWindowService _srWindow;

        [ObservableProperty]
        private object _currentView;

        [ObservableProperty]
        private eDisplayName _selectTab = eDisplayName.FileEncryption;

        public MainWindowViewModel(IServiceProvider srProvider, IWindowService srWindow)
        {
            _srProvider = srProvider;
            _srWindow = srWindow;

            OnSelectTabChanged(eDisplayName.FileEncryption);
        }

        partial void OnSelectTabChanged(eDisplayName value)
        {
            CurrentView = value switch
            {
                eDisplayName.FileEncryption => _srProvider.GetRequiredService<FileEncryption>()
            };
        }

        public static readonly byte[] KeyData =
        [
            0x01, 0x02
        ];

        public static readonly byte[] IvData =
        [
            0x03, 0x04
        ];

        /// <summary>
        /// 암호화 과정(CryptoStream)
        /// </summary>
        /// <param name="EncryptText"></param>
        /// <returns></returns>
        public byte[] AesEncrypt_Stream(string EncryptText)
        {
            byte[] targetByte = Encoding.UTF8.GetBytes(EncryptText);

            Aes aes = Aes.Create();

            ICryptoTransform encrypt = aes.CreateEncryptor(KeyData, IvData);
            
            // 1. CryptoStream: 문자열 데이터를 AES 암호문으로 변경
            // 2. MemoryStream: 암호화된 암호문 저장

            MemoryStream memoryEncrypt = new MemoryStream(); // AES 암호문을 저장하는 장소
            CryptoStream cryptoAes = new CryptoStream(memoryEncrypt, encrypt, CryptoStreamMode.Write); // AES 알고리즘의 Crypto 객체 생성

            cryptoAes.Write(targetByte, 0, targetByte.Length); // 암호문 생성

            cryptoAes.FlushFinalBlock();

            return memoryEncrypt.ToArray(); // 암호문 반환
        }

        /// <summary>
        /// 암호화 과정(ICryptoTransFrom)
        /// </summary>
        /// <param name="EncryptText"></param>
        /// <param name="keyData"></param>
        /// <param name="IvData"></param>
        /// <returns></returns>
        public byte[] AesEncrypt(string EncryptText, byte[] keyData, byte[] IvData)
        {
            byte[] targetByte = Encoding.UTF8.GetBytes(EncryptText);

            using (Aes aesAlg = Aes.Create())
            {
                ICryptoTransform encrypt = aesAlg.CreateEncryptor(keyData, IvData);

                return encrypt.TransformFinalBlock(targetByte, 0, targetByte.Length);
            }
        }

        /// <summary>
        /// 복호화 과정(ICryptoTransFrom)
        /// </summary>
        /// <param name="DecryptText"></param>
        /// <param name="keyData"></param>
        /// <param name="IvData"></param>
        /// <returns></returns>
        public byte[] AesDecrypt(byte[] targetByte, byte[] keyData, byte[] IvData)
        {
            //byte[] targetByte = Encoding.UTF8.GetBytes(DecryptText);

            using (Aes aesAlg = Aes.Create())
            {
                ICryptoTransform decrypt = aesAlg.CreateDecryptor(keyData, IvData);

                return decrypt.TransformFinalBlock(targetByte, 0, targetByte.Length);
            }
        }

        private byte[] GetRandomNumber()
        {
            return RandomNumberGenerator.GetBytes(16);
        }

        private byte[] ConvStringToBytes(string StringItem)
        {
            return Encoding.UTF32.GetBytes(StringItem);
        }

        private string ConvBytesToString(byte[] BytesItem)
        {
            return Encoding.UTF32.GetString(BytesItem, 0, BytesItem.Length);
        }

        private byte[] GetHashKey(string PassWord, byte[] EncryptSalt)
        {
            using (Rfc2898DeriveBytes rfcByte = new Rfc2898DeriveBytes(PassWord, EncryptSalt, 1000, HashAlgorithmName.SHA256))
            {
                return rfcByte.GetBytes(32);
            }
        }

        public bool GetEncryptFile(string FilePath, string PassWord)
        {
            try
            {
                string readData = string.Empty;

                using (FileStream FileStream = new FileStream(FilePath, FileMode.Open, FileAccess.Read, FileShare.None))
                {
                    byte[] buffer = new byte[FileStream.Length];
                    int readFile = FileStream.Read(buffer, 0, buffer.Length);
                    readData = Encoding.UTF8.GetString(buffer, 0, readFile);
                }

                byte[] byteSalt = GetRandomNumber(); // salt = rfc(password + salt)
                byte[] byteIv = GetRandomNumber();
                byte[] byteKey = GetHashKey(PassWord, byteSalt);

                byte[] encryptData = AesEncrypt(readData, byteKey, byteIv);

                using (FileStream file = new FileStream(FilePath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    using (BinaryWriter binWriter = new BinaryWriter(file))
                    {
                        binWriter.Write(byteSalt, 0, byteSalt.Length);
                        binWriter.Write(byteIv, 0, byteIv.Length);
                        binWriter.Write(encryptData, 0, encryptData.Length);
                    }
                }

                return true;
            }
            catch (Exception ex)
            {
                Trace.WriteLine(ex.ToString());
                return false;
            }
        }

        public bool GetDecryptFile(string FilePath, string PassWord)
        {
            try
            {
                using (FileStream FileStream = new FileStream(FilePath, FileMode.Open, FileAccess.Read, FileShare.None))
                {
                    using (BinaryReader binReader = new BinaryReader(FileStream))
                    {
                        byte[] readSalt = binReader.ReadBytes(16);
                        byte[] readIv = binReader.ReadBytes(16);
                        byte[] readData = binReader.ReadBytes((int)(FileStream.Length - FileStream.Position));
                        byte[] getKey = GetHashKey(PassWord, readSalt);

                        byte[] decryptData = AesDecrypt(readData, getKey, readIv);

                        // 복호화 완료 한 파일
                        string decrpytPath = Path.ChangeExtension(FilePath, ".txt");
                        File.WriteAllBytes(decrpytPath, decryptData);
                    }
                }

                return true;
            }
            catch (Exception ex)
            {
                Trace.WriteLine(ex.ToString());
                return false;
            }
        }
    }
}
