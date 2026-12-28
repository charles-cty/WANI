/* SPDX-License-Identifier: Apache-2.0 */
__declspec(dllimport) int WaniMissingExport(void);
int pe_start(void) { return WaniMissingExport(); }
