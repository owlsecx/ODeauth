package main

// ============================================================================
//  Channel / frequency maps (2.4 / 5 / 6 GHz)
// ============================================================================

func freqToChannel(mhz int) int {
	switch {
	case mhz == 2484:
		return 14
	case mhz >= 2412 && mhz <= 2472:
		return (mhz - 2407) / 5
	case mhz >= 5160 && mhz <= 5885:
		return (mhz - 5000) / 5
	case mhz >= 5955 && mhz <= 7115: // 6 GHz
		return (mhz - 5950) / 5
	}
	return 0
}

func channelToFreq(ch int) int {
	switch {
	case ch == 14:
		return 2484
	case ch >= 1 && ch <= 13:
		return 2407 + ch*5
	case ch >= 32 && ch <= 177:
		return 5000 + ch*5
	}
	return 0
}

func bandForChannel(ch int) string {
	switch {
	case ch >= 1 && ch <= 14:
		return "2.4GHz"
	case ch >= 32 && ch <= 177:
		return "5GHz"
	case ch >= 1 && ch <= 233:
		return "6GHz"
	}
	return "?"
}

func bandForFreq(mhz int) string {
	switch {
	case mhz >= 2400 && mhz < 2500:
		return "2.4GHz"
	case mhz >= 4900 && mhz < 5900:
		return "5GHz"
	case mhz >= 5925 && mhz <= 7125:
		return "6GHz"
	}
	return "?"
}

// is24NonOverlap reports whether a 2.4GHz channel is one of 1/6/11.
func is24NonOverlap(ch int) bool { return ch == 1 || ch == 6 || ch == 11 }

// dfsChannel reports whether a 5GHz channel requires DFS.
func dfsChannel(ch int) bool {
	return (ch >= 52 && ch <= 64) || (ch >= 100 && ch <= 144)
}

// signalQuality maps dBm to a 0..100 quality and label.
func signalQuality(dbm int) (int, string) {
	q := 2 * (dbm + 100)
	q = clampInt(q, 0, 100)
	label := "Unusable"
	switch {
	case dbm >= -50:
		label = "Excellent"
	case dbm >= -60:
		label = "Good"
	case dbm >= -70:
		label = "Fair"
	case dbm >= -80:
		label = "Weak"
	}
	return q, label
}
