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
using System.Text.RegularExpressions;
using System.Diagnostics.CodeAnalysis;

using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SSH.TOTPTool
{

    /// <summary>
    /// Where a token's configuration is read from, and how: a <see cref="TOTPConfig"/> as JSON - the same
    /// JSON Hermod's HTTP and SSH servers read - in a file only its owner may read.
    /// </summary>
    public static partial class TokenConfiguration
    {

        #region Data

        /// <summary>
        /// The largest configuration file read: a shared secret and four numbers are far less.
        /// </summary>
        public const Int32 MaxFileSize = 64 * 1024;

        /// <summary>
        /// What a user or host name put into a path may consist of: no '/', no '..', nothing a shell or a
        /// path would read as more than a name.
        /// </summary>
        [GeneratedRegex(@"^[A-Za-z0-9_][A-Za-z0-9._@:+\-]{0,127}$", RegexOptions.CultureInvariant)]
        private static partial Regex SafeName();

        #endregion


        #region ExpandPath(Path, User, Host)

        /// <summary>
        /// The given path with its tokens replaced: <c>%u</c> by the user name, <c>%h</c> by the host name,
        /// <c>%%</c> by a percent sign - the tokens <c>sshd_config</c> and <c>ssh_config</c> use for the same -
        /// and a leading <c>~/</c> by the home directory, which a shell does not do for a path in quotes.
        /// </summary>
        /// <param name="Path">The path as configured.</param>
        /// <param name="User">The user name, if known.</param>
        /// <param name="Host">The host name, if known.</param>
        /// <param name="Expanded">The path with every token replaced.</param>
        /// <param name="Error">Why it could not be expanded.</param>
        /// <param name="Home">The home directory, if known.</param>
        public static Boolean TryExpandPath(String       Path,
                                            String?      User,
                                            String?      Host,
                                            out String   Expanded,
                                            out String?  Error,
                                            String?      Home = null)
        {

            var builder = new StringBuilder(Path.Length);
            var start   = 0;

            if (Path == "~" || Path.StartsWith("~/", StringComparison.Ordinal) || Path.StartsWith("~\\", StringComparison.Ordinal))
            {

                if (String.IsNullOrEmpty(Home))
                {
                    Expanded = "";
                    Error    = $"The path '{Path}' begins with '~', and no home directory is known.";
                    return false;
                }

                builder.Append(Home.TrimEnd('/', '\\'));
                start = 1;

            }

            for (var i = start; i < Path.Length; i++)
            {

                if (Path[i] != '%')
                {
                    builder.Append(Path[i]);
                    continue;
                }

                if (++i == Path.Length)
                {
                    Expanded = "";
                    Error    = $"The path '{Path}' ends in a lone '%'.";
                    return false;
                }

                switch (Path[i])
                {

                    case '%':
                        builder.Append('%');
                        break;

                    case 'u':
                    case 'h':

                        var (what, value) = Path[i] == 'u' ? ("user", User) : ("host", Host);

                        if (String.IsNullOrEmpty(value))
                        {
                            Expanded = "";
                            Error    = $"The path '{Path}' names the {what} (%{Path[i]}), and no {what} name is known.";
                            return false;
                        }

                        if (!SafeName().IsMatch(value) || value.Contains(".."))
                        {
                            Expanded = "";
                            Error    = $"The {what} name '{value}' is not one to put into a path.";
                            return false;
                        }

                        builder.Append(value);
                        break;

                    default:
                        Expanded = "";
                        Error    = $"The path '{Path}' holds the unknown token '%{Path[i]}' (known: %u, %h, %%).";
                        return false;

                }

            }

            Expanded = builder.ToString();
            Error    = null;
            return true;

        }

        #endregion

        #region TryLoad(Path, out Config, out Error)

        /// <summary>
        /// Read the configuration in the given file.
        /// </summary>
        /// <remarks>
        /// A file that its group or anybody else may read or write is refused on Linux and macOS, as OpenSSH
        /// refuses a private key that is: the shared secret is everything an attacker needs. A configuration
        /// that asks for channel binding is refused too - an OpenSSH peer knows nothing of the session's
        /// exporter material, so no token of it could ever be right.
        /// </remarks>
        /// <param name="Path">The path of the file.</param>
        /// <param name="Config">The configuration.</param>
        /// <param name="Error">Why it could not be read.</param>
        public static Boolean TryLoad(String                                 Path,
                                      [NotNullWhen(true)]  out TOTPConfig?   Config,
                                      [NotNullWhen(false)] out String?       Error)
        {

            Config = null;

            try
            {

                var info = new FileInfo(Path);

                if (!info.Exists)
                {
                    Error = $"There is no configuration file '{Path}'.";
                    return false;
                }

                if (!OperatingSystem.IsWindows())
                {

                    const UnixFileMode others = UnixFileMode.GroupRead  | UnixFileMode.GroupWrite  | UnixFileMode.GroupExecute |
                                                UnixFileMode.OtherRead  | UnixFileMode.OtherWrite  | UnixFileMode.OtherExecute;

                    if ((info.UnixFileMode & others) != 0)
                    {
                        Error = $"The configuration file '{Path}' is accessible to others than its owner - it holds a shared secret (chmod 600 '{Path}').";
                        return false;
                    }

                }

                if (info.Length > MaxFileSize)
                {
                    Error = $"The configuration file '{Path}' is larger than {MaxFileSize} bytes.";
                    return false;
                }

                return TryParse(File.ReadAllText(Path, Encoding.UTF8), out Config, out Error, Path);

            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                Error = $"The configuration file '{Path}' could not be read: {e.Message}";
                return false;
            }

        }

        #endregion

        #region TryParse(Text, out Config, out Error, Source = "the configuration")

        /// <summary>
        /// Parse the given JSON text of a configuration.
        /// </summary>
        /// <param name="Text">The JSON text.</param>
        /// <param name="Config">The configuration.</param>
        /// <param name="Error">Why it could not be parsed.</param>
        /// <param name="Source">Where the text came from, for the error.</param>
        public static Boolean TryParse(String                                 Text,
                                       [NotNullWhen(true)]  out TOTPConfig?   Config,
                                       [NotNullWhen(false)] out String?       Error,
                                       String                                 Source = "the configuration")
        {

            Config = null;

            JObject json;

            try
            {
                json = JObject.Parse(Text);
            }
            catch (JsonException e)
            {
                Error = $"{Source} is not a JSON object: {e.Message}";
                return false;
            }

            if (!TOTPConfig.TryParse(json, out var config, out var parseError))
            {
                Error = $"{Source}: {parseError}";
                return false;
            }

            if (config.TLSChannelBinding == true)
            {
                Error = $"{Source} asks for channel binding (tlsChannelBinding), which no OpenSSH peer can take part in: " +
                        "it knows nothing of the session's exporter material.";
                return false;
            }

            // What the generator refuses - a short secret, white space in it, a length or validity time out
            // of range - is said now, and not as an exception at the first sign-in.
            try
            {
                Token.Generate(config, DateTimeOffset.UnixEpoch);
            }
            catch (ArgumentException e)
            {
                Error = $"{Source} is not usable: {e.Message}";
                return false;
            }

            Config = config;
            Error  = null;
            return true;

        }

        #endregion

        #region ToText(Config)

        /// <summary>
        /// The JSON text of the given configuration, as it is written into a file.
        /// </summary>
        /// <param name="Config">The configuration.</param>
        public static String ToText(TOTPConfig Config)
            => Config.ToJSON().ToString(Formatting.Indented) + "\n";

        #endregion

    }

}
