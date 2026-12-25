//go:build race

package policy

// underRaceDetector says the tests were built with -race, where everything runs many times
// slower. A test that measures time works on a smaller input then.
const underRaceDetector = true
