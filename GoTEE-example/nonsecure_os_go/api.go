// Copyright (c) The GoTEE authors. All Rights Reserved.
//
// Use of this source code is governed by the license
// that can be found in the LICENSE file.

package main

import (
	"github.com/usbarmory/GoTEE/syscall"
)

const (
	SYS_WRITE       = syscall.SYS_WRITE
	SYS_EXIT        = syscall.SYS_EXIT
	SYS_UNLOCK_LED  = 0x1000 // Custom syscall for unlocking LED
	SYS_LOCK_LED    = 0x1001 // Custom syscall for locking LED
	SYS_CONTROL_LED = 0x1002 // Custom syscall for controlling LED (lightweight, no RPC)
	SYS_ATTEST      = 0x1003 // Custom syscall for remote attestation
)

// defined in api_*.s
func printSecure(byte)
func exit()
func unlockLED(password string) int
func lockLED(password string) int
func controlLED(on bool) int
func requestAttestation(noncePtr, responsePtr uint32) int
