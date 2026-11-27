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
using System.Diagnostics;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SSH.TOTPTool.Tests
{

    /// <summary>
    /// The tool as a process, as pam_exec and ssh start it: its real standard streams, byte for byte.
    /// </summary>
    [TestFixture]
    public class ProcessTests
    {

        private static async Task<(Int32 ExitCode, Byte[] StandardOutput, String StandardError)> RunAsync(Byte[]                        StandardInput,
                                                                                                         IDictionary<String, String>?  Environment,
                                                                                                         CancellationToken             CancellationToken,
                                                                                                         params String[]               Arguments)
        {

            var tool     = Path.Combine(AppContext.BaseDirectory, "hermod-ssh-totp.dll");
            var dotnet   = System.Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") is { Length: > 0 } host ? host : "dotnet";

            var start    = new ProcessStartInfo(dotnet) {
                               RedirectStandardInput   = true,
                               RedirectStandardOutput  = true,
                               RedirectStandardError   = true,
                               UseShellExecute         = false
                           };

            start.ArgumentList.Add(tool);
            foreach (var argument in Arguments)
                start.ArgumentList.Add(argument);

            foreach (var (name, value) in Environment ?? new Dictionary<String, String>())
                start.Environment[name] = value;

            using var process = Process.Start(start)!;

            var output = new MemoryStream();
            var copy   = process.StandardOutput.BaseStream.CopyToAsync(output, CancellationToken);
            var error  = process.StandardError.ReadToEndAsync(CancellationToken);

            await process.StandardInput.BaseStream.WriteAsync(StandardInput, CancellationToken);
            process.StandardInput.Close();

            await process.WaitForExitAsync(CancellationToken);
            await copy;

            return (process.ExitCode, output.ToArray(), await error);

        }


        [Test]
        [CancelAfter(60_000)]
        public async Task AsPamExecStartsIt_TheExitCodeDecides(CancellationToken CancellationToken)
        {

            using var harness = new ToolHarness();
            var config        = harness.WriteConfig("alice.json", """{ "sharedSecret": "secure!Charging!", "validityTime": 30 }""");

            Assert.That(TokenConfiguration.TryLoad(config, out var totpConfig, out var loadError), Is.True, loadError);

            var token         = Token.Generate(totpConfig!, TimeProvider.System.GetUtcNow());
            var pam           = new Dictionary<String, String> { ["PAM_TYPE"] = "auth", ["PAM_USER"] = "alice" };

            var good          = await RunAsync(Encoding.UTF8.GetBytes(token + "\0"),   pam, CancellationToken, "verify", "--config", config);
            var bad           = await RunAsync(Encoding.UTF8.GetBytes("nope-nope\0"), pam, CancellationToken, "verify", "--config", config);

            Assert.Multiple(() => {
                Assert.That(good.ExitCode,       Is.EqualTo(TOTPTool.Success), good.StandardError);
                Assert.That(good.StandardOutput, Is.Empty);
                Assert.That(bad.ExitCode,        Is.EqualTo(TOTPTool.Refused), bad.StandardError);
            });

        }

        [Test]
        [CancelAfter(60_000)]
        public async Task AsSshStartsIt_TheTokenIsAllThereIsOnStandardOutput(CancellationToken CancellationToken)
        {

            using var harness = new ToolHarness();
            var config        = harness.WriteConfig("c.json", """{ "sharedSecret": "secure!Charging!", "validityTime": 30, "length": 16 }""");

            var run           = await RunAsync([], new Dictionary<String, String> { [TOTPTool.ConfigVariable] = config }, CancellationToken, "(alice@host) Password: ");
            var text          = Encoding.UTF8.GetString(run.StandardOutput);

            Assert.Multiple(() => {
                Assert.That(run.ExitCode,                                 Is.EqualTo(TOTPTool.Success), run.StandardError);
                Assert.That(run.StandardOutput.Take(3).ToArray(),         Is.Not.EqualTo(new Byte[] { 0xEF, 0xBB, 0xBF }), "no byte-order mark in front of the token");
                Assert.That(text.TrimEnd('\r', '\n'),                     Does.Match("^[0-9a-zA-Z]{16}$"));
                Assert.That(text,                                         Does.EndWith("\n"), "a line, as ssh reads it");
            });

        }

    }

}
