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

using System.Diagnostics.CodeAnalysis;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SSH.TOTPTool
{

    /// <summary>
    /// A command line that is not what its command takes.
    /// </summary>
    public sealed class CommandLineException(String Message) : Exception(Message);


    /// <summary>
    /// A command, its options (<c>--name value</c> or <c>--name=value</c>) and its other arguments - parsed
    /// by hand, so that nothing in it needs reflection and the tool compiles ahead of time without a warning.
    /// </summary>
    /// <param name="Command">The command.</param>
    /// <param name="Options">The options by name, without their dashes.</param>
    /// <param name="Positional">The arguments that are no option.</param>
    public sealed record CommandLine(String                               Command,
                                     IReadOnlyDictionary<String, String>  Options,
                                     IReadOnlyList<String>                Positional)
    {

        #region TryParse(Arguments, out CommandLine, out Error)

        /// <summary>
        /// Parse the given command line. No arguments, <c>-h</c> and <c>--help</c> are the command <c>help</c>,
        /// <c>--version</c> is <c>version</c>.
        /// </summary>
        public static Boolean TryParse(String[]                                Arguments,
                                       [NotNullWhen(true)]  out CommandLine?   CommandLine,
                                       [NotNullWhen(false)] out String?        Error)
        {

            CommandLine = null;

            if (Arguments.Length == 0 || Arguments[0] is "-h" or "--help")
            {
                CommandLine = new CommandLine("help", new Dictionary<String, String>(), []);
                Error       = null;
                return true;
            }

            if (Arguments[0] == "--version")
            {
                CommandLine = new CommandLine("version", new Dictionary<String, String>(), []);
                Error       = null;
                return true;
            }

            var command    = Arguments[0];
            var options    = new Dictionary<String, String>(StringComparer.Ordinal);
            var positional = new List<String>();

            if (command is not ("verify" or "askpass" or "generate" or "new" or "help" or "version"))
            {
                Error = $"Unknown command '{command}' (hermod-ssh-totp help says which there are).";
                return false;
            }

            for (var i = 1; i < Arguments.Length; i++)
            {

                var argument = Arguments[i];

                // Everything after "--" is an argument, whatever it looks like: a prompt may begin with dashes.
                if (argument == "--")
                {
                    positional.AddRange(Arguments.Skip(i + 1));
                    break;
                }

                if (!argument.StartsWith("--", StringComparison.Ordinal) || argument.Length == 2)
                {
                    positional.Add(argument);
                    continue;
                }

                String name, value;
                var equals = argument.IndexOf('=');

                if (equals > 0)
                {
                    name  = argument[2..equals];
                    value = argument[(equals + 1)..];
                }
                else
                {

                    name = argument[2..];

                    if (i + 1 == Arguments.Length)
                    {
                        Error = $"The option --{name} needs a value.";
                        return false;
                    }

                    value = Arguments[++i];

                }

                if (!options.TryAdd(name, value))
                {
                    Error = $"The option --{name} is given twice.";
                    return false;
                }

            }

            CommandLine = new CommandLine(command, options, positional);
            Error       = null;
            return true;

        }

        #endregion


        /// <summary>
        /// Refuse every option but the given ones.
        /// </summary>
        public void AllowOnly(params String[] Names)
        {
            foreach (var name in Options.Keys)
                if (!Names.Contains(name))
                    throw new CommandLineException($"{Command} takes no option --{name}.");
        }

        /// <summary>
        /// Refuse more than the given number of other arguments.
        /// </summary>
        public void AllowPositional(Int32 Count)
        {
            if (Positional.Count > Count)
                throw new CommandLineException(Count == 0
                                                   ? $"{Command} takes no argument '{Positional[0]}'."
                                                   : $"{Command} takes {Count} argument(s), and was given {Positional.Count}.");
        }

        /// <summary>
        /// The value of the given option, or null.
        /// </summary>
        public String? Option(String Name)
            => Options.TryGetValue(Name, out var value) ? value : null;

        /// <summary>
        /// The value of the given option, which must be there.
        /// </summary>
        public String RequiredOption(String Name)
            => Option(Name) ?? throw new CommandLineException($"{Command} needs --{Name}.");

        /// <summary>
        /// The value of the given option as a positive number, or null.
        /// </summary>
        public UInt32? UInt32Option(String Name)
        {

            if (Option(Name) is not String text)
                return null;

            return UInt32.TryParse(text, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var number) && number > 0
                       ? number
                       : throw new CommandLineException($"--{Name} must be a positive whole number, and is '{text}'.");

        }

    }

}
