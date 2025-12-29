// Copyright (c) The GoTEE authors. All Rights Reserved.
//
// Use of this source code is governed by the license
// that can be found in the LICENSE file.

package gotee

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"unsafe"

	"github.com/usbarmory/tamago/arm"
	usbarmory "github.com/usbarmory/tamago/board/usbarmory/mk2"
	"github.com/usbarmory/tamago/soc/nxp/imx6ul"

	"github.com/usbarmory/GoTEE/monitor"
	"github.com/usbarmory/GoTEE/syscall"

	"github.com/usbarmory/GoTEE-example/util"
)

var Console *util.Console

const (
	// Custom syscall numbers for LED control
	SYS_UNLOCK_LED  = 0x1000
	SYS_LOCK_LED    = 0x1001
	SYS_CONTROL_LED = 0x1002
	SYS_ATTEST      = 0x1003

	// Hardcoded password for LED access control
	LED_PASSWORD = "Hotbreakfast01"
)

// readString reads a string from non-secure memory given a pointer and length
func readString(ptr uint, length uint) string {
	if length == 0 || length > 1024 { // sanity check
		return ""
	}

	// Read bytes from non-secure memory
	bytes := make([]byte, length)
	for i := uint(0); i < length; i++ {
		bytes[i] = *(*byte)(unsafe.Pointer(uintptr(ptr + i)))
	}

	return string(bytes)
}

func goHandler(ctx *monitor.ExecCtx) (err error) {
	if ctx.ExceptionVector == arm.DATA_ABORT && ctx.NonSecure() {
		log.Printf("SM trapped Non-secure data abort pc:%#.8x", ctx.R15-8)

		log.Print(ctx)
		ctx.Stop()

		return
	}

	if ctx.ExceptionVector != arm.SUPERVISOR {
		return fmt.Errorf("exception %x", ctx.ExceptionVector)
	}

	switch ctx.A0() {
	case syscall.SYS_WRITE:
		// Override write syscall to avoid interleaved logs and to log
		// simultaneously to remote terminal and serial console.
		if Console != nil {
			util.BufferedTermLog(byte(ctx.A1()), !ctx.NonSecure(), Console.Term)
		} else {
			util.BufferedStdoutLog(byte(ctx.A1()), !ctx.NonSecure())
		}
	case syscall.SYS_EXIT:
		// support exit syscall on both security states
		ctx.Stop()
	case SYS_UNLOCK_LED:
		// Handle LED unlock syscall (only from non-secure world)
		if !ctx.NonSecure() {
			log.Printf("SM: LED unlock called from secure world, ignoring")
			ctx.R0 = 0xFFFFFFFF // -1 = failure
			return
		}

		// Read password from non-secure memory
		// R1 = pointer to string data, R2 = string length
		password := readString(ctx.A1(), ctx.A2())

		if password == LED_PASSWORD {
			ledLocked = false
			log.Printf("SM: LED unlocked by non-secure world")
			ctx.R0 = 0 // success
		} else {
			log.Printf("SM: LED unlock failed - invalid password")
			ctx.R0 = 0xFFFFFFFF // -1 = failure
		}

	case SYS_LOCK_LED:
		// Handle LED lock syscall (only from non-secure world)
		if !ctx.NonSecure() {
			log.Printf("SM: LED lock called from secure world, ignoring")
			ctx.R0 = 0xFFFFFFFF // -1 = failure
			return
		}

		// Read password from non-secure memory
		password := readString(ctx.A1(), ctx.A2())

		if password == LED_PASSWORD {
			ledLocked = true
			log.Printf("SM: LED locked by non-secure world")
			ctx.R0 = 0 // success
		} else {
			log.Printf("SM: LED lock failed - invalid password")
			ctx.R0 = 0xFFFFFFFF // -1 = failure
		}

	case SYS_CONTROL_LED:
		// Handle direct LED control syscall (only from non-secure world)
		if !ctx.NonSecure() {
			log.Printf("SM: LED control called from secure world, ignoring")
			ctx.R0 = 0xFFFFFFFF // -1 = failure
			return
		}

		// Check if LED is locked
		if ledLocked {
			log.Printf("SM: LED control blocked - LED is locked")
			ctx.R0 = 0xFFFFFFFF // -1 = failure
			return
		}

		// R1 contains bool: 0 = off, 1 = on
		ledOn := ctx.A1() != 0

		// Directly control the blue LED
		err := usbarmory.LED("blue", ledOn)
		if err != nil {
			log.Printf("SM: LED control failed: %v", err)
			ctx.R0 = 0xFFFFFFFF // -1 = failure
		} else {
			if ledOn {
				log.Printf("SM: Blue LED turned ON")
			} else {
				log.Printf("SM: Blue LED turned OFF")
			}
			ctx.R0 = 0 // success
		}

	case SYS_ATTEST:
		// Handle remote attestation request (only from non-secure world)
		if !ctx.NonSecure() {
			log.Printf("SM: Attestation called from secure world, ignoring")
			ctx.R0 = 0xFFFFFFFF // -1 = failure
			return
		}

		// R1 = pointer to nonce (uint64), R2 = pointer to response buffer
		noncePtr := ctx.A1()
		responsePtr := ctx.A2()

		// Read nonce from non-secure memory
		var nonce uint64
		nonceBytes := make([]byte, 8)
		for i := uint(0); i < 8; i++ {
			nonceBytes[i] = *(*byte)(unsafe.Pointer(uintptr(noncePtr + i)))
		}
		nonce = binary.LittleEndian.Uint64(nonceBytes)

		log.Printf("SM: Attestation request received with nonce %d", nonce)

		// Measure the applet code
		measurement := util.MeasureCode(TA)
		log.Printf("SM: Measured applet code: %x", measurement[:8])

		// Sign the measurement with WOTS
		signature := util.WOTSSign(measurement, util.SecureOSPrivateKey)
		log.Printf("SM: Generated WOTS signature (%d bytes)", len(signature))

		// Create attestation response
		var response bytes.Buffer

		// Write measurement (32 bytes)
		response.Write(measurement[:])

		// Write nonce (8 bytes)
		var nonceOut [8]byte
		binary.LittleEndian.PutUint64(nonceOut[:], nonce)
		response.Write(nonceOut[:])

		// Write signature length (4 bytes)
		var sigLen [4]byte
		binary.LittleEndian.PutUint32(sigLen[:], uint32(len(signature)))
		response.Write(sigLen[:])

		// Write signature
		response.Write(signature)

		// Write response to non-secure memory
		responseData := response.Bytes()
		for i := 0; i < len(responseData); i++ {
			*(*byte)(unsafe.Pointer(uintptr(responsePtr + uint(i)))) = responseData[i]
		}

		log.Printf("SM: Attestation response written (%d bytes total)", len(responseData))
		ctx.R0 = 0 // success

	default:
		if ctx.NonSecure() {
			log.Print(ctx)
			return errors.New("unexpected monitor call")
		} else {
			return monitor.SecureHandler(ctx)
		}
	}

	return
}

func linuxHandler(ctx *monitor.ExecCtx) (err error) {
	if !ctx.NonSecure() {
		return errors.New("unexpected processor mode")
	}

	switch ctx.ExceptionVector {
	case arm.FIQ:
		switch imx6ul.GIC.GetInterrupt(true) {
		case imx6ul.TZ_WDOG.IRQ:
			imx6ul.TZ_WDOG.Service(watchdogTimeout)
			log.Printf("SM serviced TrustZone Watchdog")
		}

		return
	case arm.SUPERVISOR:
		return monitor.NonSecureHandler(ctx)
	default:
		return fmt.Errorf("unhandled exception %x", ctx.ExceptionVector)
	}

	return
}
