// Copyright (c) 2026 Quantatest Global Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package sourcecrypto walks a real application source tree and records
// cryptographic use from Go, Python, Java, JavaScript, TypeScript, C, C++,
// and C# files, plus go.mod, package.json, requirements.txt, and pom.xml.
//
// The walk reads files from disk. It does not invent findings. Private key
// bodies are detected and then replaced with a redaction marker before any
// snippet, JSON report, or CycloneDX document is written.
//
// Classification is deterministic pattern and manifest analysis. A report is
// a first-pass inventory of what those patterns can see.
package sourcecrypto
