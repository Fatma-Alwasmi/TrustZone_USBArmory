#!/bin/bash
# Keystroke capture script for GoTEE LED demo
# Usage: sudo ./capture_keystrokes.sh
# Type your password and press Ctrl+C when done

echo "=== Keystroke Event Capture ==="
echo "Type your password (it will be visible in the log)"
echo "Press Ctrl+C when finished"
echo ""
echo "Starting capture in 3 seconds..."
sleep 3

# Use libinput debug-events to capture keystrokes
# You may need to adjust the device path
libinput debug-events --verbose | grep KEYBOARD_KEY
