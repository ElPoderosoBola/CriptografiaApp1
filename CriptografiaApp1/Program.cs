using System.Security.Cryptography;
using System.Text;

namespace SuiteCriptografica
{
    internal class Program
    {
        // Configuraciones globales
        const int SaltSize = 16;
        const int KeySize = 32; // AES-256
        const int IvSize = 16;  // AES Bloque

        static void Main(string[] args)
        {
            bool salir = false;

            while (!salir)
            {
                Console.Clear();
                Console.WriteLine("=== SUITE CRIPTOGRÁFICA (Proyecto Acceso a Datos) ===");
                Console.WriteLine("1. HASH: Calcular Hash de un fichero (SHA-256)");
                Console.WriteLine("2. HASH: Verificar Hash de un fichero");
                Console.WriteLine("3. SIMÉTRICO: Cifrar fichero (AES)");
                Console.WriteLine("4. SIMÉTRICO: Descifrar fichero (AES)");
                Console.WriteLine("5. ASIMÉTRICO: Generar claves RSA (PEM)");
                Console.WriteLine("6. ASIMÉTRICO: Cifrar fichero con Clave Pública");
                Console.WriteLine("7. ASIMÉTRICO: Descifrar fichero con Clave Privada");
                Console.WriteLine("0. Salir");
                Console.WriteLine("=====================================================");
                Console.Write("Seleccione una opción: ");

                var opcion = Console.ReadLine();
                Console.WriteLine();

                try
                {
                    switch (opcion)
                    {
                        case "1": CalcularHash(); break;
                        case "2": VerificarHash(); break;
                        case "3": MenuCifrarAES(); break;
                        case "4": MenuDescifrarAES(); break;
                        case "5": GenerarClavesRSA(); break;
                        case "6": CifrarRSA(); break;
                        case "7": DescifrarRSA(); break;
                        case "0": salir = true; break;
                        default: Console.WriteLine("Opción no reconocida."); break;
                    }
                }
                catch (Exception ex)
                {
                    Console.ForegroundColor = ConsoleColor.Red;
                    Console.WriteLine($"[ERROR]: {ex.Message}");
                    Console.ResetColor();
                }

                if (!salir)
                {
                    Console.WriteLine("\nPulse cualquier tecla para continuar...");
                    Console.ReadKey();
                }
            }
        }

        // --------------------------------------------------------------------------------
        // MÉTODOS DE APOYO (Estilo del Profesor: Separar lógica de cifrado del menú)
        // --------------------------------------------------------------------------------

        // Este método es CASI IDÉNTICO al del ejemplo 'Program.cs' del profesor
        public static void EncryptAES(Stream clearInputStream, Stream cipheredOutputStream, byte[] key, byte[] iv)
        {
            using (Aes aes = Aes.Create())
            {
                aes.Key = key;
                aes.IV = iv;
                aes.Mode = CipherMode.CBC;     // Explícito, como en su ejemplo
                aes.Padding = PaddingMode.PKCS7;

                using (CryptoStream cs = new CryptoStream(cipheredOutputStream, aes.CreateEncryptor(), CryptoStreamMode.Write))
                {
                    clearInputStream.CopyTo(cs);
                    // cs.FlushFinalBlock() se llama automáticamente al cerrar el using, pero el profe a veces lo pone. 
                    // El using se encarga de todo.
                }
            }
        }

        // Este método también sigue la estructura del profesor
        public static void DecryptAES(Stream cipheredInputStream, Stream clearOutputStream, byte[] key, byte[] iv)
        {
            using (Aes aes = Aes.Create())
            {
                aes.Key = key;
                aes.IV = iv;
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;

                using (CryptoStream cs = new CryptoStream(cipheredInputStream, aes.CreateDecryptor(), CryptoStreamMode.Read))
                {
                    cs.CopyTo(clearOutputStream);
                }
            }
        }

        // --------------------------------------------------------------------------------
        // LÓGICA DEL MENÚ
        // --------------------------------------------------------------------------------

        static void CalcularHash()
        {
            Console.Write("Ruta del fichero: ");
            string ruta = Console.ReadLine().Replace("\"", "");

            if (!File.Exists(ruta)) throw new FileNotFoundException("Fichero no encontrado.");

            using (SHA256 sha = SHA256.Create())
            {
                using (FileStream stream = File.OpenRead(ruta))
                {
                    byte[] hashBytes = sha.ComputeHash(stream);
                    string hashString = BitConverter.ToString(hashBytes).Replace("-", "").ToLower();

                    Console.ForegroundColor = ConsoleColor.Green;
                    Console.WriteLine($"HASH (SHA256): {hashString}");
                    Console.ResetColor();
                }
            }
        }

        static void VerificarHash()
        {
            Console.Write("Ruta del fichero: ");
            string ruta = Console.ReadLine().Replace("\"", "");
            if (!File.Exists(ruta)) throw new FileNotFoundException("Fichero no encontrado.");

            Console.Write("Introduzca el HASH a verificar: ");
            string hashOriginal = Console.ReadLine().Trim().ToLower();

            using (SHA256 sha = SHA256.Create())
            {
                using (FileStream stream = File.OpenRead(ruta))
                {
                    byte[] hashBytes = sha.ComputeHash(stream);
                    string hashCalculado = BitConverter.ToString(hashBytes).Replace("-", "").ToLower();

                    if (hashOriginal == hashCalculado)
                    {
                        Console.ForegroundColor = ConsoleColor.Green;
                        Console.WriteLine("VERIFICACIÓN CORRECTA: El fichero no ha sido modificado.");
                    }
                    else
                    {
                        Console.ForegroundColor = ConsoleColor.Red;
                        Console.WriteLine("VERIFICACIÓN FALLIDA: Los hashes no coinciden.");
                    }
                    Console.ResetColor();
                }
            }
        }

        static void MenuCifrarAES()
        {
            Console.Write("Ruta fichero original: ");
            string rutaIn = Console.ReadLine().Replace("\"", "");
            if (!File.Exists(rutaIn)) throw new FileNotFoundException("No existe.");

            Console.Write("Ruta fichero destino (ej: cifrado.aes): ");
            string rutaOut = Console.ReadLine();

            Console.Write("Contraseña: ");
            string pass = Console.ReadLine();

            // Lógica necesaria para usar contraseña (el ejemplo del profe usaba claves aleatorias,
            // pero el enunciado pide que el usuario meta parámetros). 
            // Usamos la forma estándar de derivar bytes.
            byte[] salt = RandomNumberGenerator.GetBytes(SaltSize);

            using (var derive = new Rfc2898DeriveBytes(pass, salt, 1000, HashAlgorithmName.SHA256))
            {
                byte[] key = derive.GetBytes(KeySize);
                byte[] iv = derive.GetBytes(IvSize);

                using (FileStream fsOut = new FileStream(rutaOut, FileMode.Create))
                {
                    // Guardamos el SALT al principio para poder descifrar luego
                    fsOut.Write(salt, 0, salt.Length);

                    using (FileStream fsIn = new FileStream(rutaIn, FileMode.Open))
                    {
                        // Llamamos al método "estilo profe"
                        EncryptAES(fsIn, fsOut, key, iv);
                    }
                }
            }
            Console.WriteLine("Fichero cifrado correctamente.");
        }

        static void MenuDescifrarAES()
        {
            Console.Write("Ruta fichero cifrado: ");
            string rutaIn = Console.ReadLine().Replace("\"", "");
            if (!File.Exists(rutaIn)) throw new FileNotFoundException("No existe.");

            Console.Write("Ruta fichero recuperado: ");
            string rutaOut = Console.ReadLine();

            Console.Write("Contraseña: ");
            string pass = Console.ReadLine();

            using (FileStream fsIn = new FileStream(rutaIn, FileMode.Open))
            {
                // Leemos el SALT del principio
                byte[] salt = new byte[SaltSize];
                if (fsIn.Read(salt, 0, salt.Length) < salt.Length)
                    throw new Exception("Fichero corrupto o no válido.");

                using (var derive = new Rfc2898DeriveBytes(pass, salt, 1000, HashAlgorithmName.SHA256))
                {
                    byte[] key = derive.GetBytes(KeySize);
                    byte[] iv = derive.GetBytes(IvSize);

                    using (FileStream fsOut = new FileStream(rutaOut, FileMode.Create))
                    {
                        // Llamamos al método "estilo profe"
                        DecryptAES(fsIn, fsOut, key, iv);
                    }
                }
            }
            Console.WriteLine("Fichero descifrado correctamente.");
        }

        static void GenerarClavesRSA()
        {
            // Usamos RSA estándar. El profesor menciona PEM en los apuntes, así que usamos eso.
            using (RSA rsa = RSA.Create(2048))
            {
                string publica = rsa.ExportRSAPublicKeyPem();
                string privada = rsa.ExportRSAPrivateKeyPem();

                File.WriteAllText("publica.pem", publica);
                File.WriteAllText("privada.pem", privada);
                Console.WriteLine("Claves generadas: 'publica.pem' y 'privada.pem'.");
            }
        }

        static void CifrarRSA()
        {
            Console.Write("Fichero a cifrar: ");
            string rutaIn = Console.ReadLine().Replace("\"", "");
            if (!File.Exists(rutaIn)) throw new FileNotFoundException("No existe.");

            Console.Write("Ruta clave PÚBLICA (.pem): ");
            string rutaKey = Console.ReadLine().Replace("\"", "");

            byte[] datos = File.ReadAllBytes(rutaIn);

            using (RSA rsa = RSA.Create())
            {
                rsa.ImportFromPem(File.ReadAllText(rutaKey));

                // Nota: RSA solo cifra datos pequeños
                byte[] cifrado = rsa.Encrypt(datos, RSAEncryptionPadding.OaepSHA256);

                File.WriteAllBytes(rutaIn + ".rsa", cifrado);
                Console.WriteLine($"Cifrado guardado en: {rutaIn}.rsa");
            }
        }

        static void DescifrarRSA()
        {
            Console.Write("Fichero a descifrar (.rsa): ");
            string rutaIn = Console.ReadLine().Replace("\"", "");
            if (!File.Exists(rutaIn)) throw new FileNotFoundException("No existe.");

            Console.Write("Ruta clave PRIVADA (.pem): ");
            string rutaKey = Console.ReadLine().Replace("\"", "");

            Console.Write("Nombre fichero salida: ");
            string rutaOut = Console.ReadLine();

            byte[] cifrado = File.ReadAllBytes(rutaIn);

            using (RSA rsa = RSA.Create())
            {
                rsa.ImportFromPem(File.ReadAllText(rutaKey));

                byte[] original = rsa.Decrypt(cifrado, RSAEncryptionPadding.OaepSHA256);

                File.WriteAllBytes(rutaOut, original);
                Console.WriteLine("Descifrado completado.");
            }
        }
    }
}