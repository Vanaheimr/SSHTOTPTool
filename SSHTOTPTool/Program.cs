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

namespace org.GraphDefined.Vanaheimr.Hermod.SSH.TOTPTool
{

    /// <summary>
    /// The process: the tool with this process's standard streams, environment and clock.
    /// </summary>
    public static class Program
    {

        public static async Task<Int32> Main(String[] Arguments)
        {

            using var standardInput  = Console.OpenStandardInput();

            // ssh reads the token off standard output up to the line feed: no byte-order mark in front of it.
            using var standardOutput = new StreamWriter(Console.OpenStandardOutput(), new UTF8Encoding(false)) { AutoFlush = true };
            using var standardError  = new StreamWriter(Console.OpenStandardError(),  new UTF8Encoding(false)) { AutoFlush = true };

            return await TOTPTool.RunAsync(
                             Arguments,
                             new ToolContext(
                                 standardInput,
                                 standardOutput,
                                 standardError,
                                 Environment.GetEnvironmentVariable,
                                 TimeProvider.System
                             )
                         ).ConfigureAwait(false);

        }

    }

}
