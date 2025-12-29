// Copyright (c) The GoTEE authors. All Rights Reserved.
//
// Use of this source code is governed by the license
// that can be found in the LICENSE file.

#include "go_asm.h"

// func printSecure(c byte)
TEXT ·printSecure(SB),$0-1
	MOVW	$const_SYS_WRITE, R0
	MOVB	c+0(FP), R1

	WORD	$0xe1600070 // smc 0

	RET

// func exit()
TEXT ·exit(SB),$0
	MOVW	$const_SYS_EXIT, R0

	WORD	$0xe1600070 // smc 0

	RET

// func unlockLED(password string) int
TEXT ·unlockLED(SB),$0-12
	MOVW	$const_SYS_UNLOCK_LED, R0
	MOVW	password_base+0(FP), R1  // pointer to string data
	MOVW	password_len+4(FP), R2   // string length

	WORD	$0xe1600070 // smc 0

	MOVW	R0, ret+8(FP)  // return value (0 = success, -1 = failure)
	RET

// func lockLED(password string) int
TEXT ·lockLED(SB),$0-12
	MOVW	$const_SYS_LOCK_LED, R0
	MOVW	password_base+0(FP), R1  // pointer to string data
	MOVW	password_len+4(FP), R2   // string length

	WORD	$0xe1600070 // smc 0

	MOVW	R0, ret+8(FP)  // return value (0 = success, -1 = failure)
	RET

// func controlLED(on bool) int
TEXT ·controlLED(SB),$0-8
	MOVW	$const_SYS_CONTROL_LED, R0
	MOVBU	on+0(FP), R1             // bool: on/off state

	WORD	$0xe1600070 // smc 0

	MOVW	R0, ret+4(FP)  // return value (0 = success, -1 = failure)
	RET

// func requestAttestation(noncePtr, responsePtr uint32) int
TEXT ·requestAttestation(SB),$0-12
	MOVW	$const_SYS_ATTEST, R0
	MOVW	noncePtr+0(FP), R1       // pointer to nonce (input)
	MOVW	responsePtr+4(FP), R2    // pointer to response buffer (output)

	WORD	$0xe1600070 // smc 0

	MOVW	R0, ret+8(FP)  // return value (0 = success, -1 = failure)
	RET

