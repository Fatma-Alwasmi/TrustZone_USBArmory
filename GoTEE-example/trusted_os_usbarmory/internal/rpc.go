// Copyright (c) The GoTEE authors. All Rights Reserved.
//
// Use of this source code is governed by the license
// that can be found in the LICENSE file.

package gotee

import (
	"errors"

	usbarmory "github.com/usbarmory/tamago/board/usbarmory/mk2"

	"github.com/usbarmory/GoTEE-example/util"
)

// RPC represents an example receiver for user mode <--> system RPC over system
// calls.
type RPC struct{}

// Global LED lock state - when true, LED access from non-secure world is blocked
var ledLocked bool = true

// Echo returns a response with the input string.
func (r *RPC) Echo(in string, out *string) error {
	*out = in
	return nil
}

// LED receives a LED state request.
func (r *RPC) LED(led util.LEDStatus, _ *bool) error {
	switch led.Name {
	case "white", "White", "WHITE":
		return errors.New("LED is secure only")
	case "blue", "Blue", "BLUE":
		// Check if LED is locked - this prevents non-secure world from accessing LED
		// Note: RPC calls from the trusted applet (secure world) bypass this check
		// since ledLocked is only enforced at the syscall level for non-secure calls
		if ledLocked {
			return errors.New("LED is locked - use unlock_led syscall with correct password")
		}
		return usbarmory.LED(led.Name, led.On)
	default:
		return errors.New("invalid LED")
	}

	return nil
}
