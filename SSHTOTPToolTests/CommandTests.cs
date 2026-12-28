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

using org.GraphDefined.Vanaheimr.TOTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SSH.TOTPTool.Tests
{

    /// <summary>
    /// The commands as pam_exec, ssh and a human call them - run in-process, with a clock that stands still.
    /// </summary>
    [TestFixture]
    public class CommandTests
    {

        private static Byte[] Bytes(String Text) => Encoding.UTF8.GetBytes(Text);


        #region verify

        [TestCase("\0",   TestName = "Verify_AcceptsTheToken(as pam_exec sends it: NUL-terminated)")]
        [TestCase("\n",   TestName = "Verify_AcceptsTheToken(as a terminal sends it: LF)")]
        [TestCase("\r\n", TestName = "Verify_AcceptsTheToken(CRLF)")]
        [TestCase("",     TestName = "Verify_AcceptsTheToken(unterminated)")]
        public async Task Verify_AcceptsTheToken(String Terminator)
        {

            using var tool = new ToolHarness();
            var config     = tool.WriteConfig("alice.json", ToolHarness.VectorConfig);

            var run        = await tool.RunWithInputAsync(Bytes(ToolHarness.VectorCurrent + Terminator), "verify", "--config", config);

            Assert.That(run.ExitCode,       Is.EqualTo(TOTPTool.Success), run.StandardError);
            Assert.That(run.StandardOutput, Is.Empty, "pam_exec gets nothing on standard output");

        }

        [Test]
        public async Task Verify_AcceptsTheSlotsBesideIt_AndRefusesTheRest()
        {

            using var tool = new ToolHarness();
            var config     = tool.WriteConfig("alice.json", ToolHarness.VectorConfig);

            Assert.Multiple(async () => {
                Assert.That((await tool.RunWithInputAsync(Bytes(ToolHarness.VectorPrevious + "\0"), "verify", "--config", config)).ExitCode, Is.EqualTo(TOTPTool.Success), "previous");
                Assert.That((await tool.RunWithInputAsync(Bytes(ToolHarness.VectorNext     + "\0"), "verify", "--config", config)).ExitCode, Is.EqualTo(TOTPTool.Success), "next");
                Assert.That((await tool.RunWithInputAsync(Bytes("akF3c7qY2uiU\0"),                  "verify", "--config", config)).ExitCode, Is.EqualTo(TOTPTool.Refused), "one character off");
                Assert.That((await tool.RunWithInputAsync(Bytes(ToolHarness.VectorCurrent + " \0"), "verify", "--config", config)).ExitCode, Is.EqualTo(TOTPTool.Refused), "a space after it");
                Assert.That((await tool.RunWithInputAsync([],                                       "verify", "--config", config)).ExitCode, Is.EqualTo(TOTPTool.Refused), "nothing");
                Assert.That((await tool.RunWithInputAsync(Bytes("\0"),                              "verify", "--config", config)).ExitCode, Is.EqualTo(TOTPTool.Refused), "an empty password");
                Assert.That((await tool.RunWithInputAsync(Bytes(new String('a', 5000)),             "verify", "--config", config)).ExitCode, Is.EqualTo(TOTPTool.Refused), "far too long");
            });

            tool.Now = ToolHarness.VectorTime.AddSeconds(60);
            var late = await tool.RunWithInputAsync(Bytes(ToolHarness.VectorCurrent + "\0"), "verify", "--config", config);

            Assert.That(late.ExitCode,      Is.EqualTo(TOTPTool.Refused), "two slots later");
            Assert.That(late.StandardError, Does.Not.Contain(ToolHarness.VectorCurrent), "a token is never written anywhere");

        }

        [Test]
        public async Task Verify_FindsTheUsersFile_ByPamUser()
        {

            using var tool = new ToolHarness();
            tool.WriteConfig("alice.json", ToolHarness.VectorConfig);
            tool.WriteConfig("bob.json",   """{ "sharedSecret": "bobs-own-shared-secret" }""");

            var path = Path.Combine(tool.Directory, "%u.json");

            tool.Environment["PAM_TYPE"] = "auth";
            tool.Environment["PAM_USER"] = "alice";
            var alice = await tool.RunWithInputAsync(Bytes(ToolHarness.VectorCurrent + "\0"), "verify", "--config", path);

            tool.Environment["PAM_USER"] = "bob";
            var bob   = await tool.RunWithInputAsync(Bytes(ToolHarness.VectorCurrent + "\0"), "verify", "--config", path);

            tool.Environment["PAM_USER"] = "carol";
            var carol = await tool.RunWithInputAsync(Bytes(ToolHarness.VectorCurrent + "\0"), "verify", "--config", path);

            tool.Environment["PAM_USER"] = "../alice";
            var evil  = await tool.RunWithInputAsync(Bytes(ToolHarness.VectorCurrent + "\0"), "verify", "--config", path);

            Assert.Multiple(() => {
                Assert.That(alice.ExitCode, Is.EqualTo(TOTPTool.Success),       alice.StandardError);
                Assert.That(alice.StandardError, Does.Contain("accepted for alice"));
                Assert.That(bob.  ExitCode, Is.EqualTo(TOTPTool.Refused),       "alice's token is not bob's");
                Assert.That(carol.ExitCode, Is.EqualTo(TOTPTool.Misconfigured), "a user without a file");
                Assert.That(evil. ExitCode, Is.EqualTo(TOTPTool.Misconfigured), "a user name that is a path");
            });

        }

        [TestCase("account")]
        [TestCase("session")]
        [TestCase("password")]
        public async Task Verify_RefusesToRunOutsideTheAuthStack(String PamType)
        {

            using var tool = new ToolHarness();
            var config     = tool.WriteConfig("alice.json", ToolHarness.VectorConfig);
            tool.Environment["PAM_TYPE"] = PamType;

            var run        = await tool.RunWithInputAsync(Bytes(ToolHarness.VectorCurrent + "\0"), "verify", "--config", config);

            Assert.That(run.ExitCode,      Is.EqualTo(TOTPTool.Misconfigured));
            Assert.That(run.StandardError, Does.Contain("'auth'"));

        }

        [Test]
        public async Task Verify_RefusesAConfigurationOthersMayRead()
        {

            if (OperatingSystem.IsWindows())
                Assert.Ignore("File modes are a Linux and macOS matter.");

            using var tool = new ToolHarness();
            var config     = tool.WriteConfig("alice.json", ToolHarness.VectorConfig, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead);

            var run        = await tool.RunWithInputAsync(Bytes(ToolHarness.VectorCurrent + "\0"), "verify", "--config", config);

            Assert.That(run.ExitCode,      Is.EqualTo(TOTPTool.Misconfigured));
            Assert.That(run.StandardError, Does.Contain("chmod 600"));

        }

        #endregion

        #region askpass

        [TestCase("(alice@server.example) Password: ")]
        [TestCase("(alice@server.example) One-time password: ")]
        [TestCase("Verification code: ")]
        [TestCase("Enter your TOTP: ")]
        public async Task Askpass_AnswersAPromptForAOneTimePassword(String Prompt)
        {

            using var tool = new ToolHarness();
            var config     = tool.WriteConfig("c.json", ToolHarness.VectorConfig);

            var run        = await tool.RunAsync("askpass", "--config", config, Prompt);

            Assert.That(run.ExitCode,       Is.EqualTo(TOTPTool.Success), run.StandardError);
            Assert.That(run.StandardOutput, Is.EqualTo(ToolHarness.VectorCurrent + Environment.NewLine));

        }

        [TestCase("Are you sure you want to continue connecting (yes/no/[fingerprint])? ")]
        [TestCase("Enter passphrase for key '/home/alice/.ssh/id_ed25519': ")]
        [TestCase("Allow use of key /home/alice/.ssh/id_ed25519?")]
        public async Task Askpass_AnswersNoOtherPrompt(String Prompt)
        {

            using var tool = new ToolHarness();
            var config     = tool.WriteConfig("c.json", ToolHarness.VectorConfig);

            var run        = await tool.RunAsync("askpass", "--config", config, Prompt);

            Assert.That(run.ExitCode,       Is.EqualTo(TOTPTool.Refused));
            Assert.That(run.StandardOutput, Is.Empty);

        }

        [Test]
        public async Task Askpass_AsSshAskpassItself_FindsTheConfigurationOfUserAndHost()
        {

            using var tool = new ToolHarness();
            System.IO.Directory.CreateDirectory(Path.Combine(tool.Directory, "server.example"));
            tool.WriteConfig(Path.Combine("server.example", "alice.json"), ToolHarness.VectorConfig);

            // What ssh does: SSH_ASKPASS is the tool, its only argument the prompt.
            tool.Environment[TOTPTool.ConfigVariable] = Path.Combine(tool.Directory, "%h", "%u.json");

            var run   = await tool.RunAsync("(alice@server.example) Password: ");
            var other = await tool.RunAsync("(bob@server.example) Password: ");
            var bare  = await tool.RunAsync("Password: ");

            Assert.Multiple(() => {
                Assert.That(run.ExitCode,       Is.EqualTo(TOTPTool.Success), run.StandardError);
                Assert.That(run.StandardOutput, Is.EqualTo(ToolHarness.VectorCurrent + Environment.NewLine));
                Assert.That(other.ExitCode,     Is.EqualTo(TOTPTool.Misconfigured), "bob has no configuration");
                Assert.That(bare.ExitCode,      Is.EqualTo(TOTPTool.Misconfigured), "a prompt that names no user, for a path that needs one");
                Assert.That(bare.StandardError, Does.Contain("name is known"));
            });

        }

        [Test]
        public async Task Askpass_AnswersThePromptsItIsToldTo()
        {

            using var tool = new ToolHarness();
            var config     = tool.WriteConfig("c.json", ToolHarness.VectorConfig);
            tool.Environment[TOTPTool.PromptVariable] = "^Hermod says: ";

            var hermod     = await tool.RunAsync("askpass", "--config", config, "Hermod says: ");
            var password   = await tool.RunAsync("askpass", "--config", config, "(alice@host) Password: ");
            var option     = await tool.RunAsync("askpass", "--config", config, "--prompt", "Password", "(alice@host) Password: ");
            var broken     = await tool.RunAsync("askpass", "--config", config, "--prompt", "(", "Password: ");

            Assert.Multiple(() => {
                Assert.That(hermod.ExitCode,   Is.EqualTo(TOTPTool.Success));
                Assert.That(password.ExitCode, Is.EqualTo(TOTPTool.Refused),       "the environment's pattern replaces the default");
                Assert.That(option.ExitCode,   Is.EqualTo(TOTPTool.Success),       "the option replaces the environment's");
                Assert.That(broken.ExitCode,   Is.EqualTo(TOTPTool.Misconfigured), "a pattern that is no regular expression");
            });

        }

        [Test]
        public async Task Askpass_WithoutAConfiguration_IsNotAskpass()
        {

            using var tool = new ToolHarness();

            var implicitRun = await tool.RunAsync("Password: ");
            var explicitRun = await tool.RunAsync("askpass", "Password: ");

            Assert.That(implicitRun.ExitCode,      Is.EqualTo(TOTPTool.Misconfigured));
            Assert.That(implicitRun.StandardError, Does.Contain("Unknown command"), "without the variable a lone argument is a command");
            Assert.That(explicitRun.ExitCode,      Is.EqualTo(TOTPTool.Misconfigured));
            Assert.That(explicitRun.StandardError, Does.Contain(TOTPTool.ConfigVariable));

        }

        #endregion

        #region generate and new

        [Test]
        public async Task Generate_WritesTheTokenOfNow()
        {

            using var tool = new ToolHarness();
            var config     = tool.WriteConfig("c.json", ToolHarness.VectorConfig);

            var run        = await tool.RunAsync("generate", "--config", config);

            Assert.That(run.ExitCode,       Is.EqualTo(TOTPTool.Success), run.StandardError);
            Assert.That(run.StandardOutput, Is.EqualTo(ToolHarness.VectorCurrent + Environment.NewLine));

        }

        [Test]
        public async Task New_WritesAnOwnerOnlyConfiguration_ThatBothEndsShare()
        {

            using var tool = new ToolHarness();
            var path       = Path.Combine(tool.Directory, "new.json");

            var created    = await tool.RunAsync("new", "--config", path, "--length", "10", "--validity", "15", "--alphabet", "0123456789", "--hash", "SHA-512");
            var again      = await tool.RunAsync("new", "--config", path);

            Assert.That(created.ExitCode, Is.EqualTo(TOTPTool.Success), created.StandardError);
            Assert.That(again.ExitCode,   Is.EqualTo(TOTPTool.Misconfigured), "an existing file is not overwritten");

            Assert.That(TokenConfiguration.TryLoad(path, out var config, out var error), Is.True, error);

            Assert.Multiple(() => {
                Assert.That(config!.SharedSecret,  Has.Length.EqualTo(32));
                Assert.That(config.Length,         Is.EqualTo(10));
                Assert.That(config.ValidityTime,   Is.EqualTo(TimeSpan.FromSeconds(15)));
                Assert.That(config.Alphabet,       Is.EqualTo("0123456789"));
                Assert.That(config.HashAlgorithm,  Is.EqualTo(TOTPHashAlgorithm.SHA512));
                if (!OperatingSystem.IsWindows())
                    Assert.That(File.GetUnixFileMode(path), Is.EqualTo(UnixFileMode.UserRead | UnixFileMode.UserWrite));
            });

            var token = (await tool.RunAsync("generate", "--config", path)).StandardOutput.Trim();
            Assert.That(token, Does.Match("^[0-9]{10}$"));
            Assert.That((await tool.RunWithInputAsync(Bytes(token + "\0"), "verify", "--config", path)).ExitCode, Is.EqualTo(TOTPTool.Success));

        }

        [TestCase("SHA3-256", TOTPHashAlgorithm.SHA3_256)]
        [TestCase("SHA3-384", TOTPHashAlgorithm.SHA3_384)]
        [TestCase("SHA3-512", TOTPHashAlgorithm.SHA3_512)]
        public async Task New_WritesAConfigurationWithSHA3_ThatWorks(String Hash, TOTPHashAlgorithm Expected)
        {

            using var tool = new ToolHarness();
            var path       = Path.Combine(tool.Directory, "new.json");

            var created    = await tool.RunAsync("new", "--config", path, "--hash", Hash);
            Assert.That(created.ExitCode, Is.EqualTo(TOTPTool.Success), created.StandardError);

            Assert.That(TokenConfiguration.TryLoad(path, out var config, out var error), Is.True, error);
            Assert.That(config!.HashAlgorithm, Is.EqualTo(Expected));

            var token      = (await tool.RunAsync("generate", "--config", path)).StandardOutput.Trim();
            Assert.That((await tool.RunWithInputAsync(Bytes(token + "\0"), "verify", "--config", path)).ExitCode, Is.EqualTo(TOTPTool.Success));

        }

        [Test]
        public async Task New_RefusesAHashItDoesNotKnow_AndNamesThoseItDoes()
        {

            using var tool = new ToolHarness();
            var path       = Path.Combine(tool.Directory, "new.json");

            var run        = await tool.RunAsync("new", "--config", path, "--hash", "MD5");

            Assert.That(run.ExitCode,      Is.EqualTo(TOTPTool.Misconfigured));
            Assert.That(run.StandardError, Does.Contain("SHA3-512"));
            Assert.That(File.Exists(path), Is.False);

        }

        #endregion

        #region the command line

        [TestCase(new String[] { "frobnicate" },                                   "Unknown command")]
        [TestCase(new String[] { "verify" },                                       "needs --config")]
        [TestCase(new String[] { "verify", "--config" },                           "needs a value")]
        [TestCase(new String[] { "verify", "--config", "a", "--config", "b" },     "given twice")]
        [TestCase(new String[] { "verify", "--config", "a", "--host", "h" },       "no option --host")]
        [TestCase(new String[] { "verify", "--config", "a", "extra" },             "no argument")]
        [TestCase(new String[] { "new", "--config", "a", "--length", "-1" },       "positive whole number")]
        [TestCase(new String[] { "new", "--config", "a", "--hash", "MD5" },        "Unknown hash")]
        public async Task AWrongCommandLine_IsSaidSo(String[] Arguments, String Why)
        {

            using var tool = new ToolHarness();
            var run        = await tool.RunAsync(Arguments);

            Assert.That(run.ExitCode,      Is.EqualTo(TOTPTool.Misconfigured));
            Assert.That(run.StandardError, Does.Contain(Why));

        }

        [TestCase("")]
        [TestCase("help")]
        [TestCase("--help")]
        public async Task Help_SaysHow(String Arguments)
        {

            using var tool = new ToolHarness();
            var run        = await tool.RunAsync(Arguments.Split(' ', StringSplitOptions.RemoveEmptyEntries));

            Assert.That(run.ExitCode,       Is.EqualTo(TOTPTool.Success));
            Assert.That(run.StandardOutput, Does.Contain("pam_exec").And.Contain("SSH_ASKPASS"));

        }

        #endregion

    }

}
