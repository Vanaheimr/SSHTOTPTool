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

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SSH.TOTPTool.Tests
{

    /// <summary>
    /// A clock that stands still.
    /// </summary>
    public sealed class FixedTimeProvider(DateTimeOffset Now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => Now;
    }


    /// <summary>
    /// What one run of the tool gave: its exit code and what it wrote.
    /// </summary>
    public sealed record ToolRun(Int32 ExitCode, String StandardOutput, String StandardError);


    /// <summary>
    /// Runs the tool in-process, in a directory of its own, with the environment, clock and standard input
    /// a test gives it.
    /// </summary>
    public sealed class ToolHarness : IDisposable
    {

        /// <summary>
        /// The time of the canonical vector "defaults-slot-boundary": exactly on a slot boundary.
        /// </summary>
        public static readonly DateTimeOffset VectorTime = DateTimeOffset.FromUnixTimeSeconds(1_718_611_200);

        /// <summary>
        /// The configuration of that vector, and its three tokens.
        /// </summary>
        public const String VectorConfig   = """{ "sharedSecret": "secure!Charging!", "validityTime": 30, "length": 12 }""";
        public const String VectorPrevious = "QT1cCdKsIb9e";
        public const String VectorCurrent  = "akF3c7qY2uiu";
        public const String VectorNext     = "1U70OgaBA48M";

        public String                       Directory    { get; }
        public Dictionary<String, String>   Environment  { get; } = new (StringComparer.Ordinal);
        public DateTimeOffset               Now          { get; set; } = VectorTime;

        public ToolHarness()
        {
            Directory = Path.Combine(Path.GetTempPath(), "hermod-ssh-totp-tests-" + Guid.NewGuid().ToString("N"));
            System.IO.Directory.CreateDirectory(Directory);
        }

        /// <summary>
        /// Write a configuration file into the harness's directory, owner-only.
        /// </summary>
        public String WriteConfig(String Name, String Json, UnixFileMode Mode = UnixFileMode.UserRead | UnixFileMode.UserWrite)
        {

            var path = Path.Combine(Directory, Name);
            File.WriteAllText(path, Json, new UTF8Encoding(false));

            if (!OperatingSystem.IsWindows())
                File.SetUnixFileMode(path, Mode);

            return path;

        }

        public Task<ToolRun> RunAsync(params String[] Arguments)
            => RunWithInputAsync([], Arguments);

        public async Task<ToolRun> RunWithInputAsync(Byte[] StandardInput, params String[] Arguments)
        {

            var output = new StringWriter();
            var error  = new StringWriter();

            var exitCode = await TOTPTool.RunAsync(
                                     Arguments,
                                     new ToolContext(
                                         new MemoryStream(StandardInput),
                                         output,
                                         error,
                                         name => Environment.TryGetValue(name, out var value) ? value : null,
                                         new FixedTimeProvider(Now)
                                     )
                                 );

            return new ToolRun(exitCode, output.ToString(), error.ToString());

        }

        public void Dispose()
        {
            try { System.IO.Directory.Delete(Directory, recursive: true); } catch (IOException) { }
        }

    }

}
