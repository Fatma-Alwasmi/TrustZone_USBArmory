// Copyright (c) The GoTEE authors. All Rights Reserved.
//
// Use of this source code is governed by the license
// that can be found in the LICENSE file.

package main

import (
	"crypto/aes"
	"crypto/sha256"
	"encoding/binary"
	"log"
	"os"
	"runtime"
	"time"
	"unsafe"

	"github.com/usbarmory/tamago/dma"
	"github.com/usbarmory/tamago/soc/nxp/imx6ul"

	"github.com/usbarmory/GoTEE-example/mem"
	"github.com/usbarmory/GoTEE-example/util"
)

//go:linkname ramStart runtime.ramStart
var ramStart uint32 = mem.NonSecureStart

//go:linkname ramSize runtime.ramSize
var ramSize uint32 = mem.NonSecureSize

//go:linkname hwinit runtime.hwinit1
func hwinit() {
	imx6ul.Init()
}

//go:linkname printk runtime.printk
func printk(c byte) {
	printSecure(c)
}

func init() {
	log.SetFlags(log.Ltime)
	log.SetOutput(os.Stdout)

	if !imx6ul.Native {
		return
	}

	switch imx6ul.Family {
	case imx6ul.IMX6UL:
		imx6ul.SetARMFreq(imx6ul.Freq528)
		imx6ul.CAAM.DeriveKeyMemory = dma.Default()
	case imx6ul.IMX6ULL:
		imx6ul.SetARMFreq(imx6ul.FreqMax)
	}
}

// ============================================================================
// Cache Side-Channel Vulnerability Demo Setup
// ============================================================================

const (
	CACHE_LINE_SIZE = 64 // ARM Cortex-A7 cache line size
	PASSWORD        = "Hotbreakfast01"
)

// KeystrokeEvent represents a simulated keyboard event
type KeystrokeEvent struct {
	Key     rune          // The character typed
	Delay   time.Duration // Time since start (cumulative)
	KeyDown bool          // Key press event
	KeyUp   bool          // Key release event
}

// Cacheable probe array - must fit in a cache line
// This will be loaded into cache before each unlock attempt
var cacheableProbe [CACHE_LINE_SIZE]byte

var keystrokeTrace = []KeystrokeEvent{
	// H (Shift released at 243ms, then 'H' released at 292ms - we start from H press)
	{Key: 'H', Delay: 0 * time.Millisecond, KeyDown: true, KeyUp: false},   // H pressed (start)
	{Key: 'H', Delay: 243 * time.Millisecond, KeyDown: false, KeyUp: true}, // Shift released
	{Key: 'H', Delay: 292 * time.Millisecond, KeyDown: false, KeyUp: true}, // H released

	// o
	{Key: 'o', Delay: 437 * time.Millisecond, KeyDown: true, KeyUp: false}, // o pressed (+145ms from H)
	{Key: 'o', Delay: 524 * time.Millisecond, KeyDown: false, KeyUp: true}, // o released (87ms hold)

	// t
	{Key: 't', Delay: 542 * time.Millisecond, KeyDown: true, KeyUp: false}, // t pressed (+18ms)
	{Key: 't', Delay: 609 * time.Millisecond, KeyDown: false, KeyUp: true}, // t released (67ms hold)

	// b
	{Key: 'b', Delay: 986 * time.Millisecond, KeyDown: true, KeyUp: false},  // b pressed (+377ms - longest gap!)
	{Key: 'b', Delay: 1031 * time.Millisecond, KeyDown: false, KeyUp: true}, // b released (45ms hold)

	// r
	{Key: 'r', Delay: 1232 * time.Millisecond, KeyDown: true, KeyUp: false}, // r pressed (+201ms)
	{Key: 'r', Delay: 1279 * time.Millisecond, KeyDown: false, KeyUp: true}, // r released (47ms hold - shortest!)

	// e
	{Key: 'e', Delay: 1316 * time.Millisecond, KeyDown: true, KeyUp: false}, // e pressed (+37ms)
	{Key: 'e', Delay: 1363 * time.Millisecond, KeyDown: false, KeyUp: true}, // e released (47ms hold)

	// a
	{Key: 'a', Delay: 1461 * time.Millisecond, KeyDown: true, KeyUp: false}, // a pressed (+98ms)
	{Key: 'a', Delay: 1534 * time.Millisecond, KeyDown: false, KeyUp: true}, // a released (73ms hold)

	// k
	{Key: 'k', Delay: 1686 * time.Millisecond, KeyDown: true, KeyUp: false}, // k pressed (+152ms)
	{Key: 'k', Delay: 1748 * time.Millisecond, KeyDown: false, KeyUp: true}, // k released (62ms hold)

	// f
	{Key: 'f', Delay: 2004 * time.Millisecond, KeyDown: true, KeyUp: false}, // f pressed (+256ms)
	{Key: 'f', Delay: 2063 * time.Millisecond, KeyDown: false, KeyUp: true}, // f released (59ms hold)

	// a
	{Key: 'a', Delay: 2080 * time.Millisecond, KeyDown: true, KeyUp: false}, // a pressed (+17ms)
	{Key: 'a', Delay: 2171 * time.Millisecond, KeyDown: false, KeyUp: true}, // a released (91ms hold)

	// s
	{Key: 's', Delay: 2285 * time.Millisecond, KeyDown: true, KeyUp: false}, // s pressed (+114ms)
	{Key: 's', Delay: 2357 * time.Millisecond, KeyDown: false, KeyUp: true}, // s released (72ms hold)

	// t
	{Key: 't', Delay: 2511 * time.Millisecond, KeyDown: true, KeyUp: false}, // t pressed (+154ms)
	{Key: 't', Delay: 2565 * time.Millisecond, KeyDown: false, KeyUp: true}, // t released (54ms hold)

	// 0
	{Key: '0', Delay: 2773 * time.Millisecond, KeyDown: true, KeyUp: false}, // 0 pressed (+208ms)
	{Key: '0', Delay: 2842 * time.Millisecond, KeyDown: false, KeyUp: true}, // 0 released (69ms hold)

	// 1
	{Key: '1', Delay: 3009 * time.Millisecond, KeyDown: true, KeyUp: false}, // 1 pressed (+167ms)
	{Key: '1', Delay: 3074 * time.Millisecond, KeyDown: false, KeyUp: true}, // 1 released (65ms hold)
}

// attack is a background goroutine that will be used for side-channel attacks
// For now, it's a placeholder that does nothing but keep running
func attack() {
	log.Printf("[ATTACK] Background attack thread started (placeholder)")
	for {
		// Placeholder for future side-channel attack implementation
		// This will be implemented in the next homework
		time.Sleep(1 * time.Second)
	}
}

// loadIntoCache forces the cacheable_probe array into CPU cache
// This creates a timing side-channel vulnerability
func loadIntoCache(probe *[CACHE_LINE_SIZE]byte) {
	// Access each byte to ensure it's loaded into cache
	var sum byte
	for i := 0; i < CACHE_LINE_SIZE; i++ {
		sum += probe[i]
	}
	// Prevent compiler optimization
	_ = sum
}

// blinkLEDWithUnlock demonstrates the vulnerable pattern:
// 1. Load data into cache
// 2. Unlock LED (password check happens here - vulnerable to timing)
// 3. Turn LED on/off (ACTUALLY controls hardware)
// 4. Lock LED again
func blinkLEDWithUnlock() {
	log.Printf("[BLINK] Starting LED blink with unlock/lock cycle")

	// Load probe into cache BEFORE the syscall
	// This makes the timing side-channel more observable
	loadIntoCache(&cacheableProbe)

	// Unlock LED with password - VULNERABLE OPERATION
	// Password comparison happens in secure world
	// Cache state affects timing of this operation
	ret := unlockLED(PASSWORD)
	if ret != 0 {
		log.Printf("[BLINK] ERROR: Failed to unlock LED")
		return
	}

	// Actually control the LED hardware
	ret = controlLED(true)
	if ret != 0 {
		log.Printf("[BLINK] ERROR: Failed to turn LED on")
	} else {
		log.Printf("[BLINK] LED ON (hardware)")
	}

	time.Sleep(100 * time.Millisecond)

	// Turn LED off
	ret = controlLED(false)
	if ret != 0 {
		log.Printf("[BLINK] ERROR: Failed to turn LED off")
	} else {
		log.Printf("[BLINK] LED OFF (hardware)")
	}

	// Lock LED again
	ret = lockLED(PASSWORD)
	if ret != 0 {
		log.Printf("[BLINK] ERROR: Failed to lock LED")
	}
}

// runVulnerableDemo runs the main vulnerable application loop
// This simulates a user typing a password with realistic keystroke timing
// LED provides visual feedback for keystrokes
func runVulnerableDemo() {
	log.Printf("=== Starting Cache Side-Channel Vulnerable Demo ===")
	log.Printf("[DEMO] Password: %s (%d characters)", PASSWORD, len(PASSWORD))

	// ========================================================================
	// SECURITY: Verify trusted applet BEFORE allowing password entry
	// ========================================================================
	log.Printf("[SECURITY] Verifying trusted applet before password entry...")

	// Generate nonce for replay protection
	nonce := uint64(time.Now().UnixNano())
	responseBuffer := make([]byte, 4096)

	noncePtr := uint32(uintptr(unsafe.Pointer(&nonce)))
	responsePtr := uint32(uintptr(unsafe.Pointer(&responseBuffer[0])))

	ret := requestAttestation(noncePtr, responsePtr)
	if ret != 0 {
		log.Printf("[SECURITY] FATAL: Attestation request failed (code: %d)", ret)
		log.Printf("[SECURITY] ABORTING: Will not type password with unverified applet!")
		return
	}

	// Parse attestation response
	var measurement [32]byte
	copy(measurement[:], responseBuffer[0:32])
	receivedNonce := binary.LittleEndian.Uint64(responseBuffer[32:40])
	sigLen := binary.LittleEndian.Uint32(responseBuffer[40:44])
	signature := responseBuffer[44 : 44+sigLen]

	// Verify nonce to prevent replay attacks
	if receivedNonce != nonce {
		log.Printf("[SECURITY] FATAL: Nonce mismatch - possible replay attack!")
		log.Printf("[SECURITY] Expected: %d, Received: %d", nonce, receivedNonce)
		log.Printf("[SECURITY] ABORTING: Will not type password!")
		return
	}
	log.Printf("[SECURITY] Nonce verified - no replay attack")

	// Verify WOTS signature
	publicKey := util.GenerateWOTSPublicKey(util.SecureOSPrivateKey)
	valid := util.WOTSVerify(measurement, signature, publicKey)
	if !valid {
		log.Printf("[SECURITY] FATAL: WOTS signature INVALID!")
		log.Printf("[SECURITY] Applet measurement: %x", measurement[:])
		log.Printf("[SECURITY] ABORTING: Applet may be compromised - will not type password!")
		return
	}
	log.Printf("[SECURITY] WOTS signature valid - applet authenticated")

	// Log the measurement for informational purposes
	actualMeasurement := ""
	for _, b := range measurement {
		actualMeasurement += string("0123456789abcdef"[b>>4])
		actualMeasurement += string("0123456789abcdef"[b&0xf])
	}
	log.Printf("[SECURITY] Applet measurement: %s", actualMeasurement)

	// In a production system, you would compare against a known-good value here
	// For this demo, we trust the signature verification from the secure monitor

	log.Printf("[SECURITY] ALL CHECKS PASSED - Applet is TRUSTED")
	log.Printf("[SECURITY] Safe to proceed with password entry")
	log.Printf("")

	// Start background attack thread
	go attack()

	log.Printf("[DEMO] Simulating realistic password typing with LED feedback")
	log.Printf("[DEMO] Keystroke trace has %d events", len(keystrokeTrace))

	// Main event loop - processes simulated keystrokes with realistic timing
	for iteration := 0; iteration < 3; iteration++ {
		log.Printf("[DEMO] === Iteration %d: Typing Password ===", iteration+1)

		// Unlock LED before keystroke simulation so LED can blink
		log.Printf("[DEMO] Unlocking LED for keystroke feedback...")
		ret := unlockLED(PASSWORD)
		if ret != 0 {
			log.Printf("[DEMO] ERROR: Failed to unlock LED, keystroke feedback disabled")
		} else {
			log.Printf("[DEMO] LED unlocked - keystroke feedback enabled")
		}

		var lastDelay time.Duration = 0
		charCount := 0

		for _, event := range keystrokeTrace {
			// Calculate inter-keystroke delay (relative to previous event)
			interKeystrokeDelay := event.Delay - lastDelay
			lastDelay = event.Delay

			// Sleep for realistic timing
			if interKeystrokeDelay > 0 {
				time.Sleep(interKeystrokeDelay)
			}

			if event.KeyDown {
				charCount++
				log.Printf("[DEMO] [+%4dms] Key '%c' DOWN (char %d/%d)",
					event.Delay/time.Millisecond, event.Key, charCount, len(PASSWORD))

				// Turn on LED for keystroke feedback
				controlLED(true)
			}

			if event.KeyUp {
				log.Printf("[DEMO] [+%4dms] Key '%c' UP",
					event.Delay/time.Millisecond, event.Key)

				// Turn off LED when key is released
				controlLED(false)
			}

			// Simulate cache line reload on each keystroke
			// This is part of the vulnerable pattern
			if event.KeyDown {
				loadIntoCache(&cacheableProbe)
			}
		}

		// After keystroke sequence, lock LED again
		log.Printf("[DEMO] Keystroke simulation complete, locking LED...")
		ret = lockLED(PASSWORD)
		if ret != 0 {
			log.Printf("[DEMO] ERROR: Failed to lock LED")
		}

		// Perform one final unlock/blink/lock cycle
		log.Printf("[DEMO] Performing final unlock/blink/lock cycle")
		blinkLEDWithUnlock()

		// Brief pause between iterations
		if iteration < 2 {
			log.Printf("[DEMO] Pausing before next iteration...")
			time.Sleep(1 * time.Second)
		}
	}

	log.Printf("=== Cache Side-Channel Vulnerable Demo Complete ===")
}

// testAttestation demonstrates remote attestation of the trusted applet
func testAttestation() {
	log.Printf("=== Testing Remote Attestation ===")

	// generate a nonce for replay protection
	nonce := uint64(time.Now().UnixNano())
	log.Printf("Generated nonce: %d", nonce)

	// allocate buffer for the attestation response
	// response format: measurement (32) + nonce (8) + sig_len (4) + signature (variable)
	responseBuffer := make([]byte, 4096) // Large enough for response

	// get pointers to pass to syscall
	noncePtr := uint32(uintptr(unsafe.Pointer(&nonce)))
	responsePtr := uint32(uintptr(unsafe.Pointer(&responseBuffer[0])))

	log.Printf("Requesting attestation from Secure Monitor...")
	ret := requestAttestation(noncePtr, responsePtr)

	if ret != 0 {
		log.Printf("ERROR: Attestation request failed (return code: %d)", ret)
		return
	}

	log.Printf("SUCCESS: Attestation response received!")

	// Parse the response
	var measurement [32]byte
	copy(measurement[:], responseBuffer[0:32])

	receivedNonce := binary.LittleEndian.Uint64(responseBuffer[32:40])
	sigLen := binary.LittleEndian.Uint32(responseBuffer[40:44])
	signature := responseBuffer[44 : 44+sigLen]

	log.Printf("Applet Measurement: %x", measurement[:])
	log.Printf("Nonce (echo): %d", receivedNonce)
	log.Printf("Signature Length: %d bytes", sigLen)
	log.Printf("Signature (first 32 bytes): %x", signature[:min(32, len(signature))])

	// Verify nonce matches
	if receivedNonce != nonce {
		log.Printf("WARNING: Nonce mismatch! Possible replay attack")
		log.Printf("  Expected: %d, Received: %d", nonce, receivedNonce)
	} else {
		log.Printf("Nonce verified - no replay attack detected")
	}

	// Verify the signature using WOTS
	publicKey := util.GenerateWOTSPublicKey(util.SecureOSPrivateKey)
	valid := util.WOTSVerify(measurement, signature, publicKey)

	if valid {
		log.Printf("WOTS signature VALID - applet is trusted!")
	} else {
		log.Printf("WOTS signature INVALID - applet may be compromised!")
	}

	// Known good measurement for comparison (you would hard-code this after building)
	// For demo purposes, we'll just show what was measured
	log.Printf("This measurement should be compared against a known-good value")
	log.Printf("In a real system, the nonsecure OS would reject untrusted applets")

	log.Printf("=== Remote Attestation Test Complete ===")
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func main() {
	log.Printf("%s/%s (%s) • system/supervisor (Non-secure:%v)", runtime.GOOS, runtime.GOARCH, runtime.Version(), imx6ul.ARM.NonSecure())

	if imx6ul.Native {
		var err error
		var k []byte

		log.Printf("supervisor is about to perform hardware key derivation")

		switch {
		case imx6ul.CAAM != nil:
			// derived key differs in non-secure
			k = make([]byte, sha256.Size)
			err = imx6ul.CAAM.DeriveKey(make([]byte, sha256.Size), k)
		case imx6ul.DCP != nil:
			// this fails after restrictions are in place (see trusted_os/tz.go)
			imx6ul.DCP.Init()
			k, err = imx6ul.DCP.DeriveKey(make([]byte, aes.BlockSize), make([]byte, aes.BlockSize), -1)
		}

		if err != nil {
			log.Printf("supervisor failed to derive key (%v)", err)
		} else {
			log.Printf("supervisor successfully derived key (%x)", k)
		}
	}

	// ========================================================================
	// Part 3 tests
	// ========================================================================
	/*
		// Test LED lock/unlock functionality
		log.Printf("=== Testing LED Access Control ===")

		// Test 1: Try to unlock with wrong password
		log.Printf("Test 1: Attempting to unlock LED with wrong password...")
		ret := unlockLED("wrong_password")
		if ret == 0 {
			log.Printf("  UNEXPECTED: LED unlocked with wrong password!")
		} else {
			log.Printf("  EXPECTED: LED unlock failed (return code: %d)", ret)
		}

		// Test 2: Try to unlock with correct password
		log.Printf("Test 2: Attempting to unlock LED with correct password...")
		ret = unlockLED("Hotbreakfast01")
		if ret == 0 {
			log.Printf("  SUCCESS: LED unlocked!")
		} else {
			log.Printf("  FAILED: LED unlock failed (return code: %d)", ret)
		}

		// Test 3: Try to lock with correct password
		log.Printf("Test 3: Attempting to lock LED with correct password...")
		ret = lockLED("Hotbreakfast01")
		if ret == 0 {
			log.Printf("  SUCCESS: LED locked!")
		} else {
			log.Printf("  FAILED: LED lock failed (return code: %d)", ret)
		}

		// Test 4: Unlock again for trusted applet to use
		log.Printf("Test 4: Unlocking LED for trusted applet to use...")
		ret = unlockLED("Hotbreakfast01")
		if ret == 0 {
			log.Printf("  SUCCESS: LED unlocked for trusted applet!")
			log.Printf("  (Trusted applet will now control LED via RPC)")
		} else {
			log.Printf("  FAILED: LED unlock failed (return code: %d)", ret)
		}

		log.Printf("=== LED Access Control Tests Complete ===")
		log.Printf("Note: RPC LED tests will run in trusted applet (see applet logs)")
	*/

	// ========================================================================
	// NEW: Cache Side-Channel Vulnerable Demo
	// ========================================================================

	// Initialize cacheable probe array with some data
	for i := 0; i < CACHE_LINE_SIZE; i++ {
		cacheableProbe[i] = byte(i)
	}

	// Run the vulnerable demo application
	runVulnerableDemo()

	// ========================================================================
	// Remote Attestation Demo
	// ========================================================================

	log.Printf("\n")
	log.Printf("Waiting 2 seconds before attestation test...")
	time.Sleep(2 * time.Second)

	// Test remote attestation
	testAttestation()

	// uncomment to test memory protection
	//mem.TestAccess("Non-secure OS")

	// yield back to secure monitor
	log.Printf("supervisor is about to yield back")
	exit()

	// this should be unreachable
	log.Printf("supervisor says goodbye")
}
