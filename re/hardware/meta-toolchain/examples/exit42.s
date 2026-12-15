/*
 * exit42.s — the smallest useful Meta binary: exit(42).
 *
 * Build and run (prints RC=42 on the device):
 *     ../build_meta.sh exit42.s exit42.tiny 0 5
 *     ../host/push_run.py exit42.tiny        # -> "RC=42"
 *
 * Shows the whole syscall convention in three instructions: number -> D1Re0,
 * first arg -> D1Ar1, trap = SWITCH #0x440000 (traditional Linux numbers:
 * exit=1). A clean RC=42 proves the toolchain + ELF wrapper + exec harness all
 * work end to end before you trust anything bigger.
 */
	.text
	.global _start
_start:
	MOV	D1Ar1,#42		/* exit status */
	MOV	D1Re0,#1		/* __NR_exit */
	SWITCH	#0x440000
