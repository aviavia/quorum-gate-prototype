package benchmark

import (
	"math"
	"sort"
)

const z95 = 1.959963984540054

// Rate is a count out of a total with a 95% interval.
type Rate struct {
	K     int     `json:"k"`
	N     int     `json:"n"`
	Value float64 `json:"value"`
	Low   float64 `json:"low"`
	High  float64 `json:"high"`
}

// Wilson returns k/n with the Wilson 95% interval.
func Wilson(k, n int) Rate {
	if n <= 0 {
		return Rate{K: k, N: n, High: 1}
	}
	p, nn := float64(k)/float64(n), float64(n)
	d := 1 + z95*z95/nn
	c := (p + z95*z95/(2*nn)) / d
	h := z95 * math.Sqrt(p*(1-p)/nn+z95*z95/(4*nn*nn)) / d
	return Rate{K: k, N: n, Value: p, Low: math.Max(0, c-h), High: math.Min(1, c+h)}
}

// ExactUpper returns k/n with the exact (Clopper-Pearson) one-sided 95%
// upper bound: the largest true rate under which seeing k or fewer in n
// still has a 5% chance. With k = 0 it is about 3/n.
func ExactUpper(k, n int) Rate {
	r := Rate{K: k, N: n, High: 1}
	if n <= 0 {
		return r
	}
	r.Value = float64(k) / float64(n)
	if k >= n {
		return r
	}
	lo, hi := r.Value, 1.0
	for i := 0; i < 100; i++ {
		mid := (lo + hi) / 2
		if binomCDF(k, n, mid) > 0.05 {
			lo = mid
		} else {
			hi = mid
		}
	}
	r.High = hi
	return r
}

func binomCDF(k, n int, p float64) float64 {
	if p <= 0 {
		return 1
	}
	if p >= 1 {
		return 0
	}
	lg := func(x int) float64 { v, _ := math.Lgamma(float64(x + 1)); return v }
	sum := 0.0
	for i := 0; i <= k; i++ {
		sum += math.Exp(lg(n) - lg(i) - lg(n-i) + float64(i)*math.Log(p) + float64(n-i)*math.Log(1-p))
	}
	return math.Min(1, sum)
}

// percentile returns the value at or above which the given share of the
// sorted values lies (nearest rank). Zero for no values.
func percentile(v []float64, share float64) float64 {
	if len(v) == 0 {
		return 0
	}
	s := append([]float64(nil), v...)
	sort.Float64s(s)
	i := int(math.Ceil(share*float64(len(s)))) - 1
	if i < 0 {
		i = 0
	}
	return s[i]
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
