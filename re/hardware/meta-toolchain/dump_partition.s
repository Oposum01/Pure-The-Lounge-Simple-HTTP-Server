/*
 * dump_partition.s — stream a device/partition over TCP to a host listener.
 *
 * Flow (traditional Linux Meta syscall numbers, trap = SWITCH #0x440000):
 *     fd_in  = open(path, O_RDONLY, 0)        ; #5
 *     fd_sck = socket(AF_INET, SOCK_STREAM, 0); #102 socketcall(SYS_SOCKET=1)
 *              connect(fd_sck, &addr, 16)     ; #102 socketcall(SYS_CONNECT=3)
 *     loop:  n = read(fd_in, _buf, 4096)      ; #3  -> stop at n<=0 (EOF)
 *            write-all(fd_sck, _buf, n)       ; #4  (sockets can short-write!)
 *     close(fd_sck); exit(0)
 *
 * ABI: syscall number -> D1Re0, return -> D0Re0, args ->
 *      D1Ar1,D0Ar2,D1Ar3,D0Ar4; socketcall takes the call number in D1Ar1 and a
 *      pointer to a 3-word args array (built on the stack at A0StP) in D0Ar2.
 * `_buf` is the zero-filled scratch mapped by wrap_elf.py (--bss 4096).
 *
 * build_dumper.py rewrites the two @@-marked lines for the device + listener.
 * Read the CHAR device /dev/mtdN, NOT /dev/mtdblockN: the block device rounds
 * down to whole 512-byte sectors and silently drops the tail of a partition
 * whose size is not a 512-multiple (e.g. nvs mtd1 = 0x40f80 -> 896 bytes lost).
 */
	.data
path:	.asciz "/dev/mtd1"                                  /* @@PATH@@ */
	.align 4
addr:	.byte 2,0, 0x00,0x00, 127,0,0,1, 0,0,0,0,0,0,0,0     /* @@SOCKADDR@@ family=AF_INET, port(BE), ip(BE), pad */
	.text
	.global _start
_start:
	ADD	A0StP,A0StP,#0x40		/* reserve stack scratch for socketcall args */
	/* fd_in = open(path, O_RDONLY, 0) */
	MOVT	D1Ar1,#HI(path)
	ADD	D1Ar1,D1Ar1,#LO(path)
	MOV	D0Ar2,#0
	MOV	D1Ar3,#0
	MOV	D1Re0,#5
	SWITCH	#0x440000
	MOV	D0.5,D0Re0			/* fd_in (callee-saved across syscalls) */
	/* fd_sock = socket(AF_INET=2, SOCK_STREAM=1, 0) via socketcall(SYS_SOCKET=1) */
	MOV	D0.7,#2
	SETD	[A0StP+#-16],D0.7
	MOV	D0.7,#1
	SETD	[A0StP+#-12],D0.7
	MOV	D0.7,#0
	SETD	[A0StP+#-8],D0.7
	MOV	D1Ar1,#1
	SUB	D0Ar2,A0StP,#16
	MOV	D1Re0,#102
	SWITCH	#0x440000
	MOV	D1.5,D0Re0			/* fd_sock */
	/* connect(fd_sock, &addr, 16) via socketcall(SYS_CONNECT=3) */
	SETD	[A0StP+#-16],D1.5
	MOVT	D0.7,#HI(addr)
	ADD	D0.7,D0.7,#LO(addr)
	SETD	[A0StP+#-12],D0.7
	MOV	D0.7,#16
	SETD	[A0StP+#-8],D0.7
	MOV	D1Ar1,#3
	SUB	D0Ar2,A0StP,#16
	MOV	D1Re0,#102
	SWITCH	#0x440000
loop:
	/* n = read(fd_in, _buf, 4096) */
	MOV	D1Ar1,D0.5
	MOVT	D0Ar2,#HI(_buf)
	ADD	D0Ar2,D0Ar2,#LO(_buf)
	MOV	D1Ar3,#4096
	MOV	D1Re0,#3
	SWITCH	#0x440000
	MOV	D0.6,D0Re0			/* rem = n */
	CMP	D0.6,#0
	BLE	done				/* n<=0 -> EOF/error */
	/* write-all: send exactly `rem` bytes (TCP write may be partial) */
	MOVT	D1.6,#HI(_buf)
	ADD	D1.6,D1.6,#LO(_buf)		/* ptr = _buf */
wloop:
	MOV	D1Ar1,D1.5
	MOV	D0Ar2,D1.6
	MOV	D1Ar3,D0.6
	MOV	D1Re0,#4
	SWITCH	#0x440000
	CMP	D0Re0,#0
	BLE	done				/* write error -> abort */
	ADD	D1.6,D1.6,D0Re0			/* ptr += written */
	SUB	D0.6,D0.6,D0Re0			/* rem -= written */
	CMP	D0.6,#0
	BGT	wloop
	B	loop
done:
	/* close(fd_sock) */
	MOV	D1Ar1,D1.5
	MOV	D1Re0,#6
	SWITCH	#0x440000
	/* exit(0) */
	MOV	D1Ar1,#0
	MOV	D1Re0,#1
	SWITCH	#0x440000
