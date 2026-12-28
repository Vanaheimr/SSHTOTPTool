/*
 * Copyright (c) 2010-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr Hermod <https://www.github.com/Vanaheimr/Hermod>
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#region Usings

using System.Text;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using System.Diagnostics.CodeAnalysis;

using org.GraphDefined.Vanaheimr.TOTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SSH.TOTPTool
{

    /// <summary>
    /// What the tool runs with: its standard streams, its environment and its clock - the process's own in
    /// <see cref="Program"/>, and whatever a test hands it.
    /// </summary>
    /// <param name="StandardInput">Where <c>verify</c> reads the token from.</param>
    /// <param name="StandardOutput">Where a token is written.</param>
    /// <param name="StandardError">Where everything else is written.</param>
    /// <param name="Environment">The environment variables.</param>
    /// <param name="TimeProvider">The clock.</param>
    public sealed record ToolContext(Stream                 StandardInput,
                                     TextWriter             StandardOutput,
                                     TextWriter             StandardError,
                                     Func<String, String?>  Environment,
                                     TimeProvider           TimeProvider);


    /// <summary>
    /// hermod-ssh-totp: Hermod's time-based one-time password for an unmodified OpenSSH - checked by
    /// <c>sshd</c> through <c>pam_exec</c>, sent by <c>ssh</c> through <c>SSH_ASKPASS</c>.
    /// </summary>
    public static partial class TOTPTool
    {

        #region Data

        /// <summary>The token was good, or one was written.</summary>
        public const Int32   Success                = 0;

        /// <summary>The token was not good, or this was not a prompt to answer.</summary>
        public const Int32   Refused                = 1;

        /// <summary>The command line or the configuration is wrong: nothing was decided.</summary>
        public const Int32   Misconfigured          = 2;

        /// <summary>
        /// The configuration file of <c>askpass</c>, which <c>ssh</c> starts with nothing but the prompt.
        /// </summary>
        public const String  ConfigVariable         = "HERMOD_SSH_TOTP_CONFIG";

        /// <summary>
        /// The pattern a prompt has to match for <c>askpass</c> to answer it with a token.
        /// </summary>
        public const String  PromptVariable         = "HERMOD_SSH_TOTP_PROMPT";

        /// <summary>
        /// The prompts <c>askpass</c> answers unless it is told otherwise: what pam_exec asks
        /// ("Password: "), what Hermod's server asks ("One-time password: ") and the usual words for a
        /// one-time code - but not a passphrase, and not a question to answer with yes or no.
        /// </summary>
        public const String  DefaultPromptPattern   = @"(?i)(one-time|password|verification|\bcode\b|\botp\b|\btotp\b|\btoken\b)";

        /// <summary>
        /// The longest token <c>verify</c> reads; anything longer is not one.
        /// </summary>
        public const Int32   MaxTokenBytes          = 1024;

        private static readonly String[] Commands   = [ "verify", "askpass", "generate", "new", "help", "version" ];

        /// <summary>
        /// What OpenSSH puts in front of a keyboard-interactive prompt since 8.4: "(user@host) ".
        /// </summary>
        [GeneratedRegex(@"^\((?<user>[^@()\s]+)@(?<host>[^()\s]+)\)\s", RegexOptions.CultureInvariant)]
        private static partial Regex OpenSshPromptPrefix();

        #endregion


        #region RunAsync(Arguments, Context, CancellationToken = default)

        /// <summary>
        /// Run the tool with the given command line.
        /// </summary>
        /// <param name="Arguments">The command line, without the program's name.</param>
        /// <param name="Context">The streams, the environment and the clock.</param>
        /// <param name="CancellationToken">A token to cancel the run.</param>
        /// <returns>The exit code: <see cref="Success"/>, <see cref="Refused"/> or <see cref="Misconfigured"/>.</returns>
        public static async Task<Int32> RunAsync(String[]           Arguments,
                                                 ToolContext        Context,
                                                 CancellationToken  CancellationToken = default)
        {

            // ssh starts SSH_ASKPASS with the prompt as its only argument. Named as SSH_ASKPASS itself, and
            // with a configuration given in the environment, the tool is that program.
            if (Arguments.Length == 1 &&
                !Commands.Contains(Arguments[0]) &&
                !Arguments[0].StartsWith('-') &&
                !String.IsNullOrEmpty(Context.Environment(ConfigVariable)))
            {
                return Askpass(new CommandLine("askpass", new Dictionary<String, String>(), [ Arguments[0] ]), Context);
            }

            if (!CommandLine.TryParse(Arguments, out var commandLine, out var error))
                return Fail(Context, error);

            try
            {
                return commandLine.Command switch {
                           "verify"    => await VerifyAsync(commandLine, Context, CancellationToken).ConfigureAwait(false),
                           "askpass"   => Askpass (commandLine, Context),
                           "generate"  => Generate(commandLine, Context),
                           "new"       => New     (commandLine, Context),
                           "version"   => Version (Context),
                           _           => Help    (Context)
                       };
            }
            catch (CommandLineException e)
            {
                return Fail(Context, e.Message);
            }

        }

        #endregion


        #region (private) VerifyAsync(CommandLine, Context, CancellationToken)

        /// <summary>
        /// pam_exec's side: read the token from standard input (<c>expose_authtok</c>), say by the exit code
        /// whether it is good. The user is PAM's (<c>PAM_USER</c>) unless <c>--user</c> names one.
        /// </summary>
        private static async Task<Int32> VerifyAsync(CommandLine        CommandLine,
                                                     ToolContext        Context,
                                                     CancellationToken  CancellationToken)
        {

            CommandLine.AllowOnly("config", "user");
            CommandLine.AllowPositional(0);

            // Only the auth stack hands the token over; anywhere else in the PAM configuration this line is
            // a mistake, and an exit code of 0 there would let everybody through.
            var pamType = Context.Environment("PAM_TYPE");
            if (pamType is not null && pamType != "auth")
                return Fail(Context, $"verify belongs into the 'auth' stack of the PAM configuration, not into '{pamType}'.");

            var user = CommandLine.Option("user") ?? Context.Environment("PAM_USER");

            if (!TryLoad(CommandLine.RequiredOption("config"), user, null, Context, out var config))
                return Misconfigured;

            var token = await ReadTokenAsync(Context.StandardInput, CancellationToken).ConfigureAwait(false);

            if (token is null)
            {
                Context.StandardError.WriteLine($"hermod-ssh-totp: refused{ForUser(user)}: what was sent is no token.");
                return Refused;
            }

            if (Token.Verify(config, token, Context.TimeProvider.GetUtcNow()))
            {
                Context.StandardError.WriteLine($"hermod-ssh-totp: accepted{ForUser(user)}.");
                return Success;
            }

            Context.StandardError.WriteLine($"hermod-ssh-totp: refused{ForUser(user)}: not the token of this time.");
            return Refused;

        }

        #endregion

        #region (private) Askpass    (CommandLine, Context)

        /// <summary>
        /// ssh's side: answer a prompt for a one-time password with the current token, and any other prompt
        /// with nothing. OpenSSH names user and host in front of a keyboard-interactive prompt, so a path with
        /// <c>%u</c> and <c>%h</c> finds the configuration of the account being signed in to.
        /// </summary>
        private static Int32 Askpass(CommandLine  CommandLine,
                                     ToolContext  Context)
        {

            CommandLine.AllowOnly("config", "prompt", "user", "host");
            CommandLine.AllowPositional(1);

            var prompt = CommandLine.Positional.FirstOrDefault();
            if (prompt is null)
                return Fail(Context, "askpass needs the prompt, as ssh passes it.");

            var pattern = CommandLine.Option("prompt") ?? Context.Environment(PromptVariable) ?? DefaultPromptPattern;

            Boolean isForUs;
            try
            {
                isForUs = Regex.IsMatch(prompt, pattern, RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));
            }
            catch (ArgumentException e)
            {
                return Fail(Context, $"The prompt pattern '{pattern}' is not a regular expression: {e.Message}");
            }
            catch (RegexMatchTimeoutException)
            {
                return Fail(Context, $"The prompt pattern '{pattern}' took too long to match.");
            }

            if (!isForUs)
            {
                Context.StandardError.WriteLine($"hermod-ssh-totp: not a prompt for a one-time password, not answered: {prompt.Trim()}");
                return Refused;
            }

            var prefix = OpenSshPromptPrefix().Match(prompt);
            var user   = CommandLine.Option("user") ?? (prefix.Success ? prefix.Groups["user"].Value : null);
            var host   = CommandLine.Option("host") ?? (prefix.Success ? prefix.Groups["host"].Value : null);

            var path   = CommandLine.Option("config") ?? Context.Environment(ConfigVariable);
            if (String.IsNullOrEmpty(path))
                return Fail(Context, $"askpass needs a configuration: --config, or the environment variable {ConfigVariable}.");

            if (!TryLoad(path, user, host, Context, out var config))
                return Misconfigured;

            Context.StandardOutput.WriteLine(Token.Generate(config, Context.TimeProvider.GetUtcNow()));
            return Success;

        }

        #endregion

        #region (private) Generate   (CommandLine, Context)

        /// <summary>
        /// The current token, for a human or a script.
        /// </summary>
        private static Int32 Generate(CommandLine  CommandLine,
                                      ToolContext  Context)
        {

            CommandLine.AllowOnly("config", "user", "host");
            CommandLine.AllowPositional(0);

            if (!TryLoad(CommandLine.RequiredOption("config"), CommandLine.Option("user"), CommandLine.Option("host"), Context, out var config))
                return Misconfigured;

            Context.StandardOutput.WriteLine(Token.Generate(config, Context.TimeProvider.GetUtcNow()));
            return Success;

        }

        #endregion

        #region (private) New        (CommandLine, Context)

        /// <summary>
        /// Write a new configuration with a fresh random shared secret into a file only its owner may read.
        /// </summary>
        private static Int32 New(CommandLine  CommandLine,
                                 ToolContext  Context)
        {

            CommandLine.AllowOnly("config", "user", "host", "length", "validity", "alphabet", "hash");
            CommandLine.AllowPositional(0);

            if (!TokenConfiguration.TryExpandPath(CommandLine.RequiredOption("config"), CommandLine.Option("user"), CommandLine.Option("host"), out var path, out var expandError, HomeOf(Context)))
                return Fail(Context, expandError!);

            var length   = CommandLine.UInt32Option("length")   ?? 12;
            var validity = CommandLine.UInt32Option("validity") ?? 30;
            var alphabet = CommandLine.Option("alphabet");

            var hash     = TOTPHashAlgorithm.SHA256;
            if (CommandLine.Option("hash") is String hashText && !TOTPHashAlgorithmExtensions.TryParse(hashText, out hash))
                return Fail(Context, $"Unknown hash algorithm '{hashText}' (SHA256, SHA384, SHA512, SHA3-256, SHA3-384 or SHA3-512).");

            // 32 characters of 62: about 190 bits, and no white space, which the generator refuses.
            var secret   = RandomNumberGenerator.GetString("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ", 32);
            var text     = TokenConfiguration.ToText(new TOTPConfig(secret, TimeSpan.FromSeconds(validity), length, alphabet, hash));

            // Written only if it reads back as a usable configuration.
            if (!TokenConfiguration.TryParse(text, out _, out var parseError, "The new configuration"))
                return Fail(Context, parseError);

            try
            {

                var options = new FileStreamOptions {
                                  Mode    = FileMode.CreateNew,
                                  Access  = FileAccess.Write,
                                  Share   = FileShare.None
                              };

                if (!OperatingSystem.IsWindows())
                    options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;

                using (var writer = new StreamWriter(path, new UTF8Encoding(false), options))
                    writer.Write(text);

            }
            catch (IOException) when (File.Exists(path))
            {
                return Fail(Context, $"'{path}' exists already, and is not overwritten.");
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                return Fail(Context, $"'{path}' could not be written: {e.Message}");
            }

            Context.StandardError.WriteLine($"hermod-ssh-totp: wrote a new configuration to '{path}' (owner-only). " +
                                            "Both ends need the same one: copy it to the other side the way you would copy a private key.");
            return Success;

        }

        #endregion

        #region (private) Version    (Context)

        private static Int32 Version(ToolContext Context)
        {

            var assembly = typeof(TOTPTool).Assembly;
            var version  = assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "unknown";
            var commit   = assembly.GetCustomAttributes<AssemblyMetadataAttribute>().FirstOrDefault(attribute => attribute.Key == "GitCommit")?.Value ?? "unknown";

            Context.StandardOutput.WriteLine($"hermod-ssh-totp {version} (built from {commit})");
            return Success;

        }

        #endregion

        #region (private) Help       (Context)

        private static Int32 Help(ToolContext Context)
        {

            Context.StandardOutput.Write(
                $$"""
                hermod-ssh-totp - Hermod's time-based one-time password for an unmodified OpenSSH

                  hermod-ssh-totp verify   --config PATH [--user NAME]
                      For sshd, through pam_exec: reads the token from standard input
                      (pam_exec expose_authtok) and exits 0 if it is the token of now, or of
                      the time slot before or after it. The user is PAM_USER by default.

                  hermod-ssh-totp askpass  [--config PATH] [--prompt REGEX] PROMPT
                  hermod-ssh-totp PROMPT                   (as SSH_ASKPASS, with {{ConfigVariable}} set)
                      For ssh: writes the current token if PROMPT asks for a one-time password,
                      and nothing otherwise. OpenSSH's "(user@host) " in front of the prompt
                      fills %u and %h of the path.

                  hermod-ssh-totp generate --config PATH [--user NAME] [--host NAME]
                      Writes the current token.

                  hermod-ssh-totp new      --config PATH [--length N] [--validity SECONDS]
                                           [--alphabet CHARS]
                                           [--hash SHA256|SHA384|SHA512|SHA3-256|SHA3-384|SHA3-512]
                      Writes a new configuration with a random shared secret (owner-only).

                  hermod-ssh-totp version | help

                PATH may hold %u (user), %h (host) and %%. The file is a TOTPConfig as JSON:
                  { "sharedSecret": "...", "validityTime": 30, "length": 12,
                    "alphabet": "...", "hashAlgorithm": "SHA256" }
                and must be readable by its owner alone.

                Environment: {{ConfigVariable}} (the configuration of askpass),
                             {{PromptVariable}} (the prompts askpass answers, a regular
                             expression; default {{DefaultPromptPattern}}).

                Exit codes: 0 accepted / written, 1 refused / not answered, 2 misconfigured.

                """);

            return Success;

        }

        #endregion


        #region (private) helpers

        private static Boolean TryLoad(String                                Path,
                                       String?                               User,
                                       String?                               Host,
                                       ToolContext                           Context,
                                       [NotNullWhen(true)] out TOTPConfig?   Config)
        {

            Config = null;

            if (!TokenConfiguration.TryExpandPath(Path, User, Host, out var expanded, out var error, HomeOf(Context)))
            {
                Fail(Context, error!);
                return false;
            }

            if (!TokenConfiguration.TryLoad(expanded, out Config, out error))
            {
                Fail(Context, error);
                return false;
            }

            return true;

        }

        /// <summary>
        /// The token as pam_exec writes it: the password and a terminating NUL. A human at a terminal ends
        /// it with a line feed instead; either end is cut off, and nothing else. Null when what was sent is
        /// empty or longer than any token.
        /// </summary>
        internal static async Task<String?> ReadTokenAsync(Stream             Input,
                                                           CancellationToken  CancellationToken)
        {

            var buffer = new Byte[MaxTokenBytes + 1];
            var length = 0;

            while (length < buffer.Length)
            {
                var read = await Input.ReadAsync(buffer.AsMemory(length), CancellationToken).ConfigureAwait(false);
                if (read == 0)
                    break;
                length += read;

                // pam_exec closes the pipe after the NUL, a terminal does not after the line feed: the end of
                // the token is the end of what is read, whichever comes first.
                if (buffer.AsSpan(length - read, read).IndexOfAny((Byte) 0, (Byte) '\n') >= 0)
                    break;
            }

            var end = buffer.AsSpan(0, length).IndexOfAny((Byte) 0, (Byte) '\n');

            if (end < 0)
                end = length;

            if (end > MaxTokenBytes)
            {
                CryptographicOperations.ZeroMemory(buffer);
                return null;
            }

            var token = Encoding.UTF8.GetString(buffer, 0, end).TrimEnd('\r');

            CryptographicOperations.ZeroMemory(buffer);

            return token.Length > 0 ? token : null;

        }

        private static String? HomeOf(ToolContext Context)
            => Context.Environment("HOME") is { Length: > 0 } home ? home : Context.Environment("USERPROFILE");

        private static String ForUser(String? User)
            => String.IsNullOrEmpty(User) ? "" : $" for {User}";

        private static Int32 Fail(ToolContext Context, String Message)
        {
            Context.StandardError.WriteLine($"hermod-ssh-totp: {Message}");
            return Misconfigured;
        }

        #endregion

    }

}
