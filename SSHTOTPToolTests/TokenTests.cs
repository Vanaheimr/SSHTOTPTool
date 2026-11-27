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

using System.Text.Json;
using System.Text.Json.Nodes;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SSH.TOTPTool.Tests
{

    /// <summary>
    /// The token and its configuration file: the canonical vectors that hold Hermod and TOTP.ts to the
    /// same format, read through the very JSON a configuration file holds.
    /// </summary>
    [TestFixture]
    public class TokenTests
    {

        #region Vectors

        public sealed record Vector(String Id, String ConfigJson, DateTimeOffset Time, String Previous, String Current, String Next)
        {
            public override String ToString() => Id;
        }

        /// <summary>
        /// Every vector of totp-test-vectors.json that needs nothing but an unbound token, with its input
        /// written as the configuration file of this tool would hold it.
        /// </summary>
        public static IEnumerable<Vector> Vectors()
        {

            var file = JsonNode.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "TestVectors", "totp-test-vectors.json")))!;

            foreach (var vector in file["vectors"]!.AsArray())
            {

                if (vector!["requires"] is not null)
                    continue;

                var input  = vector["input"]!;
                var config = new JsonObject { ["sharedSecret"] = input["sharedSecret"]!.GetValue<String>() };

                if (input["validityTimeSeconds"] is JsonNode validity) config["validityTime"]  = validity.GetValue<Int32>();
                if (input["totpLength"]          is JsonNode length)   config["length"]        = length.  GetValue<Int32>();
                if (input["alphabet"]            is JsonNode alphabet) config["alphabet"]      = alphabet.GetValue<String>();
                if (input["hashAlgorithm"]       is JsonNode hash)     config["hashAlgorithm"] = hash.    GetValue<String>();

                var expected = vector["expected"]!;

                yield return new Vector(vector["id"]!.GetValue<String>(),
                                        config.ToJsonString(),
                                        DateTimeOffset.FromUnixTimeMilliseconds(input["unixTimestampMillis"]!.GetValue<Int64>()),
                                        expected["previous"]!.GetValue<String>(),
                                        expected["current"]!. GetValue<String>(),
                                        expected["next"]!.    GetValue<String>());

            }

        }

        #endregion


        #region TheTokenOfAConfigurationFile_IsTheTokenOfTheVector

        [TestCaseSource(nameof(Vectors))]
        public void TheTokenOfAConfigurationFile_IsTheTokenOfTheVector(Vector Vector)
        {

            Assert.That(TokenConfiguration.TryParse(Vector.ConfigJson, out var config, out var error), Is.True, error);

            Assert.Multiple(() => {
                Assert.That(Token.Generate(config!, Vector.Time),                  Is.EqualTo(Vector.Current),  "current");
                Assert.That(Token.Verify  (config!, Vector.Previous, Vector.Time), Is.True,                     "previous is still good");
                Assert.That(Token.Verify  (config!, Vector.Current,  Vector.Time), Is.True,                     "current is good");
                Assert.That(Token.Verify  (config!, Vector.Next,     Vector.Time), Is.True,                     "next is good already");
            });

        }

        #endregion

        #region TheVectorsAreThere

        [Test]
        public void TheVectorsAreThere()
            => Assert.That(Vectors().Count(), Is.GreaterThan(20), "the vector file was found and read");

        #endregion

        #region ATokenIsGoodInItsSlotAndTheTwoBesideIt_AndNowhereElse

        [Test]
        public void ATokenIsGoodInItsSlotAndTheTwoBesideIt_AndNowhereElse()
        {

            Assert.That(TokenConfiguration.TryParse(ToolHarness.VectorConfig, out var config, out var error), Is.True, error);

            var time = ToolHarness.VectorTime;

            Assert.Multiple(() => {
                Assert.That(Token.Verify(config!, ToolHarness.VectorCurrent, time.AddSeconds( 59)), Is.True,  "a clock one slot ahead");
                Assert.That(Token.Verify(config!, ToolHarness.VectorCurrent, time.AddSeconds(-30)), Is.True,  "a clock one slot behind");
                Assert.That(Token.Verify(config!, ToolHarness.VectorCurrent, time.AddSeconds( 60)), Is.False, "two slots later");
                Assert.That(Token.Verify(config!, ToolHarness.VectorCurrent, time.AddSeconds(-31)), Is.False, "two slots earlier");
                Assert.That(Token.Verify(config!, ToolHarness.VectorCurrent.ToUpperInvariant(), time), Is.False, "the case counts");
                Assert.That(Token.Verify(config!, "",                        time),                 Is.False, "nothing");
            });

        }

        #endregion

        #region AConfigurationThatCannotWork_IsRefused

        [TestCase("""{ "sharedSecret": "secure!Charging!", "tlsChannelBinding": true }""",  "channel binding")]
        [TestCase("""{ "sharedSecret": "too-short" }""",                                    "at least 16")]
        [TestCase("""{ "sharedSecret": "secure!Charging!", "length": 2 }""",                "between 4 and 255")]
        [TestCase("""{ "validityTime": 30 }""",                                             "shared secret")]
        [TestCase("""[ "secure!Charging!" ]""",                                             "not a JSON object")]
        [TestCase("""not json""",                                                           "not a JSON object")]
        public void AConfigurationThatCannotWork_IsRefused(String Json, String Why)
        {
            Assert.That(TokenConfiguration.TryParse(Json, out _, out var error), Is.False);
            Assert.That(error, Does.Contain(Why).IgnoreCase);
        }

        #endregion

        #region APathIsExpandedWithSafeNamesOnly

        [TestCase("/etc/hermod-ssh-totp/%u.json", "alice",    null,          "/etc/hermod-ssh-totp/alice.json")]
        [TestCase("~/.ssh/totp/%h/%u.json",       "bob",      "example.org", "/home/bob/.ssh/totp/example.org/bob.json")]
        [TestCase("/tmp/100%%-%u",                "x.y_z-1",  null,          "/tmp/100%-x.y_z-1")]
        [TestCase("/no/tokens.json",              null,       null,          "/no/tokens.json")]
        [TestCase("/not/~/home",                  null,       null,          "/not/~/home")]
        public void APathIsExpanded(String Path, String? User, String? Host, String Expected)
        {
            Assert.That(TokenConfiguration.TryExpandPath(Path, User, Host, out var expanded, out var error, Home: "/home/bob/"), Is.True, error);
            Assert.That(expanded, Is.EqualTo(Expected));
        }

        [Test]
        public void AHomeDirectoryIsNeededForATilde()
        {
            Assert.That(TokenConfiguration.TryExpandPath("~/x.json", null, null, out _, out var error), Is.False);
            Assert.That(error, Does.Contain("no home directory"));
        }

        [TestCase("/etc/%u.json",  "../root", null)]
        [TestCase("/etc/%u.json",  "a/b",     null)]
        [TestCase("/etc/%u.json",  ".hidden", null)]
        [TestCase("/etc/%u.json",  "a..b",    null)]
        [TestCase("/etc/%u.json",  null,      null)]
        [TestCase("/etc/%h.json",  "alice",   "host/../x")]
        [TestCase("/etc/%x.json",  "alice",   null)]
        [TestCase("/etc/trail%",   "alice",   null)]
        public void APathIsNotExpanded(String Path, String? User, String? Host)
            => Assert.That(TokenConfiguration.TryExpandPath(Path, User, Host, out _, out _), Is.False);

        #endregion

    }

}
