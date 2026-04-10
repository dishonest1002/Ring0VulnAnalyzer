/*
 * client.cpp
 *
 * User-mode client for Ring0VulnAnalyzer.
 * Sends IOCTL_RUN_SCAN to the kernel driver, receives the findings,
 * computes a security score and renders a colored report to the console.
 *
 * Result buffer (~50 KB) is heap-allocated to avoid stack overflow.
 * All handles and allocations are released on every exit path.
 */

#include <windows.h>
#include <stdio.h>
#include "shared_types.h"

#define C_RST  "\x1b[0m"
#define C_BOLD "\x1b[1m"
#define C_RED  "\x1b[91m"
#define C_YEL  "\x1b[93m"
#define C_GRN  "\x1b[92m"
#define C_CYN  "\x1b[96m"
#define C_MAG  "\x1b[95m"
#define C_GRY  "\x1b[90m"
#define C_WHT  "\x1b[97m"

static void EnableAnsi()
{
	HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
	if (h == INVALID_HANDLE_VALUE) return;
	DWORD mode = 0;
	if (GetConsoleMode(h, &mode))
		SetConsoleMode(h, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
}

static int VulnWeight(VULN_TYPE t)
{
	switch (t) {
	case VulnHiddenModule:    return 40;
	case VulnImportHijack:    return 30;
	case VulnWritableSection: return 20;
	case VulnSuspiciousBase:  return 15;
	default:                  return  5;
	}
}

static int CalcScore(const VULN_SCAN_RESULT* r)
{
	int score = 100;
	for (unsigned int i = 0; i < r->Count; i++) {
		score -= VulnWeight(r->Entries[i].Type);
		if (score <= 0) return 0;
	}
	return score;
}

static const char* VulnName(VULN_TYPE t)
{
	switch (t) {
	case VulnWritableSection: return "WRITE+EXEC SECTION";
	case VulnImportHijack:    return "IAT HIJACK";
	case VulnSuspiciousBase:  return "SUSPICIOUS BASE";
	case VulnHiddenModule:    return "HIDDEN MODULE (DKOM)";
	default:                  return "UNKNOWN";
	}
}

static const char* VulnSev(VULN_TYPE t)
{
	switch (t) {
	case VulnHiddenModule:    return "CRITICAL ";
	case VulnImportHijack:    return "HIGH     ";
	case VulnWritableSection: return "MEDIUM   ";
	case VulnSuspiciousBase:  return "LOW      ";
	default:                  return "INFO     ";
	}
}

static const char* VulnColor(VULN_TYPE t)
{
	switch (t) {
	case VulnHiddenModule:    return C_RED;
	case VulnImportHijack:    return C_MAG;
	case VulnWritableSection: return C_YEL;
	case VulnSuspiciousBase:  return C_CYN;
	default:                  return C_WHT;
	}
}

static const char* ScoreColor(int s) { return s >= 70 ? C_GRN : s >= 40 ? C_YEL : C_RED; }

static const char* ScoreLabel(int s)
{
	if (s >= 90) return "EXCELLENT";
	if (s >= 70) return "GOOD";
	if (s >= 50) return "MODERATE";
	if (s >= 30) return "BAD";
	return "CRITICAL";
}

static void Sep()
{
	printf(C_GRY "  ---------------------------------------------------------------\n" C_RST);
}

static void SectionTitle(const char* title)
{
	printf("\n" C_BOLD C_WHT "  %s\n" C_RST, title);
	Sep();
}

static void PrintScoreBar(int score)
{
	const int   W = 44;
	int         filled = (score * W) / 100;
	const char* col = ScoreColor(score);

	printf("  Score  : [" C_BOLD);
	printf("%s", col);
	for (int i = 0; i < W; i++) putchar(i < filled ? '#' : '-');
	printf(C_RST "]  " C_BOLD "%s%d/100" C_RST "  " C_BOLD "%s%s" C_RST "\n",
		col, score, col, ScoreLabel(score));
}

static void PrintSummary(const VULN_SCAN_RESULT* r)
{
	int cCrit = 0, cHigh = 0, cMed = 0, cLow = 0;
	for (unsigned int i = 0; i < r->Count; i++) {
		switch (r->Entries[i].Type) {
		case VulnHiddenModule:    cCrit++; break;
		case VulnImportHijack:    cHigh++; break;
		case VulnWritableSection: cMed++;  break;
		case VulnSuspiciousBase:  cLow++;  break;
		default: break;
		}
	}
	printf("\n  Findings summary:\n");
	printf("    " C_RED  "[CRITICAL]" C_RST "  DKOM / Hidden Modules   : %d  (-40 pts each)\n", cCrit);
	printf("    " C_MAG  "[HIGH]    " C_RST "  IAT Hijacks             : %d  (-30 pts each)\n", cHigh);
	printf("    " C_YEL  "[MEDIUM]  " C_RST "  Write+Exec Sections     : %d  (-20 pts each)\n", cMed);
	printf("    " C_CYN  "[LOW]     " C_RST "  Suspicious Base         : %d  (-15 pts each)\n", cLow);
	printf("    " C_GRY  "Total                   : %u" C_RST "\n", r->Count);
	Sep();
}

static void PrintDetailed(const VULN_SCAN_RESULT* r)
{
	SectionTitle("DETAILED FINDINGS");
	for (unsigned int i = 0; i < r->Count; i++) {
		const VULN_ENTRY* e = &r->Entries[i];
		const char* col = VulnColor(e->Type);

		printf("  " C_BOLD "[%02u]" C_RST "  %s%s" C_RST "  " C_BOLD "%s" C_RST "\n",
			i + 1, col, VulnSev(e->Type), VulnName(e->Type));
		printf("        " C_GRY "Module " C_RST ": " C_WHT "%ws"         C_RST "\n", e->ModuleName);
		printf("        " C_GRY "Base   " C_RST ": " C_WHT "0x%p"        C_RST "\n", e->ModuleBase);
		printf("        " C_GRY "Size   " C_RST ": " C_WHT "0x%zX bytes" C_RST "\n", e->ModuleSize);
		printf("        " C_GRY "Detail " C_RST ": %s%ws"                C_RST "\n", col, e->Details);
		printf("        " C_GRY "Penalty" C_RST ": %s-%d pts"            C_RST "\n", col, VulnWeight(e->Type));
		Sep();
	}
}

static void PrintVerdict(int score)
{
	printf("\n  " C_BOLD "VERDICT : " C_RST);
	if (score >= 90) printf(C_GRN "System is clean. No action required.\n"           C_RST);
	else if (score >= 70) printf(C_GRN "Minor issues detected. Review findings above.\n"  C_RST);
	else if (score >= 50) printf(C_YEL "Moderate risk. Investigate suspicious modules.\n" C_RST);
	else if (score >= 30) printf(C_RED "HIGH RISK. Possible rootkit or malware!\n"        C_RST);
	else                  printf(C_RED "CRITICAL! System is likely compromised!\n"        C_RST);
	printf("\n");
}

int main()
{
	EnableAnsi();

	printf("\n" C_BOLD C_WHT
		"  ================================================================\n"
		"    Ring0VulnAnalyzer  --  Kernel Vulnerability Scanner  v1.0\n"
		"  ================================================================\n"
		C_RST "\n");

	HANDLE hDev = CreateFileW(
		L"\\\\.\\Ring0VulnAnalyzer",
		GENERIC_READ | GENERIC_WRITE,
		0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);

	if (hDev == INVALID_HANDLE_VALUE) {
		fprintf(stderr,
			C_RED "  [!] Cannot open device (0x%08lX)\n" C_RST
			C_GRY "      Run: sc start Ring0VulnAnalyzer\n\n" C_RST,
			GetLastError());
		system("pause");
		return 1;
	}

	printf(C_GRN "  [+]" C_RST " Device opened\n");
	printf(C_CYN "  [*]" C_RST " Scanning kernel modules...\n");

	VULN_SCAN_RESULT* pResult = (VULN_SCAN_RESULT*)HeapAlloc(
		GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(VULN_SCAN_RESULT));

	if (!pResult) {
		CloseHandle(hDev);
		fprintf(stderr, C_RED "  [!] HeapAlloc failed\n" C_RST);
		system("pause");
		return 1;
	}

	DWORD got = 0;
	BOOL  ok = DeviceIoControl(
		hDev, IOCTL_RUN_SCAN,
		NULL, 0,
		pResult, sizeof(VULN_SCAN_RESULT),
		&got, NULL);

	CloseHandle(hDev);

	if (!ok) {
		fprintf(stderr, C_RED "  [!] DeviceIoControl failed: 0x%08lX\n" C_RST,
			GetLastError());
		HeapFree(GetProcessHeap(), 0, pResult);
		system("pause");
		return 1;
	}

	int score = CalcScore(pResult);

	SectionTitle("SYSTEM SECURITY SCORE");
	PrintScoreBar(score);
	PrintSummary(pResult);

	if (pResult->Count == 0)
		printf("\n  " C_GRN "[+]" C_RST " No vulnerabilities detected. System is clean.\n\n");
	else
		PrintDetailed(pResult);

	PrintVerdict(score);

	HeapFree(GetProcessHeap(), 0, pResult);
	system("pause");
	return 0;
}
