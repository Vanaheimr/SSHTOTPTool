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
using System.Security.Cryptography;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SSH.TOTPTool
{

    /// <summary>
    /// The token of Hermod's time-based one-time password (<see cref="TOTPGenerator"/>, the format TOTP.ts
    /// shares), not bound to any session - the very token Hermod's SSH server asks for with its
    /// <c>HermodTotpKeyboardInteractive</c> factor.
    /// </summary>
    public static class Token
    {

        #region Generate(Config, Timestamp)

        /// <summary>
        /// The token of the given configuration at the given time.
        /// </summary>
        /// <param name="Config">The shared secret and how a token is made of it.</param>
        /// <param name="Timestamp">The time.</param>
        public static String Generate(TOTPConfig      Config,
                                      DateTimeOffset  Timestamp)

            => TOTPGenerator.GenerateTOTP(
                   Config.SharedSecret,
                   Config.ValidityTime,
                   Config.Length ?? 12,
                   Config.Alphabet,
                   Timestamp,
                   null,
                   Config.HashAlgorithm
               ).Current;

        #endregion

        #region Verify  (Config, Sent, Timestamp)

        /// <summary>
        /// Whether the given token is the one of the given configuration at the given time - or the one of
        /// the time slot before or after it, for two clocks that do not agree to the second. Compared in
        /// constant time. Nothing is remembered: within that window a token is good as often as it is sent,
        /// and a short validity time is what keeps the window small.
        /// </summary>
        /// <param name="Config">The shared secret and how a token is made of it.</param>
        /// <param name="Sent">The token as it was sent.</param>
        /// <param name="Timestamp">The time.</param>
        public static Boolean Verify(TOTPConfig      Config,
                                     String          Sent,
                                     DateTimeOffset  Timestamp)
        {

            if (String.IsNullOrEmpty(Sent))
                return false;

            var (previous, current, next, _, _) = TOTPGenerator.GenerateTOTPs(
                                                      Config.SharedSecret,
                                                      Config.ValidityTime,
                                                      Config.Length ?? 12,
                                                      Config.Alphabet,
                                                      Timestamp,
                                                      null,
                                                      Config.HashAlgorithm
                                                  );

            var sent    = Encoding.UTF8.GetBytes(Sent);

            // All three compared, whichever matches: how long it takes says nothing about which.
            var matches = false;

            foreach (var expected in new[] { previous, current, next })
                matches |= CryptographicOperations.FixedTimeEquals(sent, Encoding.UTF8.GetBytes(expected));

            return matches;

        }

        #endregion

    }

}
