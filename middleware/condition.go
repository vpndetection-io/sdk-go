// Package middleware holds the framework-agnostic half of a web middleware:
// resolve a client address, classify it, and decide whether to block.
//
// A framework adapter - sdk-go-nethttp, sdk-go-gin - keeps only the parts that
// are genuinely framework-shaped and shares everything here, so the shared
// conformance corpus is asserted once for Go rather than once per framework.
package middleware

import (
	"fmt"
	"maps"
	"math"
	"reflect"
	"slices"
	"strings"

	vpndetection "github.com/vpndetection-io/sdk-go/v5"
	"github.com/vpndetection-io/sdk-go/v5/internal/held"
)

// BlockCondition is what makes a request worth blocking, written in the shape
// of a Result and keyed by the wire's own names.
//
// Only the members you name are considered, and they must all hold. A member
// set to false or nil is ignored entirely - a condition states the positive
// signals you act on, so there is no way to write "block when this is false",
// which would otherwise read as blocking everybody.
//
//	middleware.BlockCondition{"is_vpn": true}
//	middleware.BlockCondition{"is_vpn": true, "vpn": middleware.BlockCondition{"provider": "nordvpn"}}
//	middleware.BlockCondition{"resproxy": middleware.BlockCondition{"hits": middleware.Gte(5)}}
//	middleware.BlockCondition{"vpn": middleware.BlockCondition{"confidence": middleware.AnyOf("high", "medium")}}
//
// A value may be a scalar (equality, strings without regard to case; a defined
// type such as vpndetection.VerdictSpoofed counts as its kind), an AnyOf or any
// slice of such values (any-of), a Bound with at least one limit, or a nested
// BlockCondition. Validate refuses any other value, which no answer could match.
type BlockCondition map[string]any

// Conditions is a list of conditions, any one of which blocking is enough.
type Conditions []BlockCondition

// Bound compares a numeric member. Every field set must hold, so two of them
// are a range: Gte(5).Lt(100).
type Bound struct {
	GteV *float64
	GtV  *float64
	LteV *float64
	LtV  *float64
}

// Gte bounds a member at or above v.
func Gte(v float64) Bound { return Bound{GteV: &v} }

// Gt bounds a member strictly above v.
func Gt(v float64) Bound { return Bound{GtV: &v} }

// Lte bounds a member at or below v.
func Lte(v float64) Bound { return Bound{LteV: &v} }

// Lt bounds a member strictly below v.
func Lt(v float64) Bound { return Bound{LtV: &v} }

// Gte narrows an existing bound, so Gte(5).Lt(100) is a range.
func (b Bound) Gte(v float64) Bound { b.GteV = &v; return b }

// Gt narrows an existing bound.
func (b Bound) Gt(v float64) Bound { b.GtV = &v; return b }

// Lte narrows an existing bound.
func (b Bound) Lte(v float64) Bound { b.LteV = &v; return b }

// Lt narrows an existing bound.
func (b Bound) Lt(v float64) Bound { b.LtV = &v; return b }

// AnyOf matches a member equal to any one of these, for an enum-like field. A
// slice, []string{"high", "medium"}, says the same.
func AnyOf(values ...any) anyOf { return anyOf(values) }

type anyOf []any

// Matches reports whether an answer satisfies the condition and should
// therefore be blocked.
func Matches(conditions Conditions, result *vpndetection.Result) bool {
	value := reflect.ValueOf(result).Elem()
	unserved := unservedBy(result)
	for _, one := range conditions {
		if matchesStruct(one, value, "", unserved) {
			return true
		}
	}
	return false
}

// The wire paths the answer left out although the member's Go type is not
// optional (asn.type on the free plan, is_vpn past a free key's full answers
// for the day), which are absent whatever the value reads.
func unservedBy(result *vpndetection.Result) map[string]bool {
	paths := map[string]bool{}
	for _, path := range held.Unserved(result) {
		paths[path] = true
	}
	return paths
}

// MissingMembers names the top-level members a condition asks about that this
// answer did not carry, and by its path (asn.type) a member inside an object
// every plan gets that the answer left out.
//
// A field your plan does not include is absent rather than false, so a
// condition naming one can never match and the block would silently never fire.
// Gating is per top-level member, which is why only the first path segment is
// checked: a detail object present but empty is a real answer meaning the flag
// is false, not a plan gap.
//
// The AS's type and is_vpn are the members that are absent without being nil:
// their Go types stay a string and a bool until the next major, so they read
// empty and false where the answer left them out (the type on the free plan,
// is_vpn past a free key's full answers for the day, when trial_expired is
// true), and what tells that from a served empty string or a served false is
// what the answer carried.
//
// A bogon's answer reports nothing missing: it is synthesized in the widest
// shape, so every member is present but a user agent's verdict, which the API
// answers for a bogon and the client does not, and which no plan gap explains.
func MissingMembers(conditions Conditions, result *vpndetection.Result) []string {
	if result.IsBogon {
		return nil
	}
	value := reflect.ValueOf(result).Elem()
	unserved := unservedBy(result)
	seen := map[string]bool{}
	var missing []string
	for _, one := range conditions {
		collectMissing(one, value, "", unserved, seen, &missing)
	}
	return missing
}

// Reports a top-level member the answer lacks, and below it only what unserved
// names: gating is per top-level member, so a member missing inside an object
// the answer carries is no plan gap.
func collectMissing(condition BlockCondition, value reflect.Value, prefix string, unserved, seen map[string]bool,
	missing *[]string) {
	for member, want := range condition {
		path := prefix + member
		if ConstraintCount(want) == 0 || seen[path] {
			continue
		}
		field, ok := fieldFor(value, member)
		if unserved[path] || prefix == "" && (!ok || isAbsent(field)) {
			seen[path] = true
			*missing = append(*missing, path)
			continue
		}
		if nested, isObject := want.(BlockCondition); isObject {
			if got := deref(field); got.Kind() == reflect.Struct {
				collectMissing(nested, got, path+".", unserved, seen, missing)
			}
		}
	}
}

// Validate refuses a condition that constrains nothing, and a term no answer
// could match.
//
// Ignoring false means BlockCondition{"is_vpn": false} and an empty one have no
// terms left to satisfy, so they would match every answer and block all
// traffic. Nobody writes that on purpose, and failing when the middleware is
// built beats discovering it in production. A Bound with no limit is the same
// mistake in a member, and a term of a type matchesValue cannot compare (a
// pointer, a plain map, a struct) is the opposite one: it blocks nobody and
// says nothing.
func Validate(conditions Conditions) error {
	if len(conditions) == 0 {
		return nil
	}
	for _, one := range conditions {
		if ConstraintCount(one) == 0 {
			return fmt.Errorf(
				"vpndetection: block condition constrains nothing, which would block every "+
					"request; a member set to false or nil is ignored, so state the positive "+
					"signals you act on (got %v)", map[string]any(one))
		}
		if err := checkMembers(one, ""); err != nil {
			return err
		}
	}
	return nil
}

func checkMembers(condition BlockCondition, prefix string) error {
	for _, member := range slices.Sorted(maps.Keys(condition)) {
		if err := checkTerm(condition[member], prefix+member, false); err != nil {
			return err
		}
	}
	return nil
}

// checkTerm refuses what matchesValue cannot compare. A nil or false member is
// ignored, but inside a list it is a term that never matches.
func checkTerm(want any, path string, inList bool) error {
	switch w := want.(type) {
	case nil:
		if !inList {
			return nil
		}
	case BlockCondition:
		return checkMembers(w, path+".")
	case Bound:
		if why := w.refusal(); why != "" {
			return fmt.Errorf("vpndetection: block condition term %s is a Bound %s, which would match "+
				"every number; give it a limit with Gte, Gt, Lte or Lt", path, why)
		}
		return nil
	default:
		if terms, ok := termsOf(want); ok {
			for _, term := range terms {
				if err := checkTerm(term, path, true); err != nil {
					return err
				}
			}
			return nil
		}
		value := reflect.ValueOf(want)
		_, isNumber := asFloat(value)
		if isNumber || value.Kind() == reflect.String || value.Kind() == reflect.Bool {
			return nil
		}
	}
	return fmt.Errorf("vpndetection: block condition term %s is a %T, which no answer matches; use a "+
		"string, a number, a bool, a slice or AnyOf of those, a Bound, or a nested BlockCondition", path, want)
}

// A Bound with no limit holds for every number, and a NaN one for every number
// whatever the others say.
func (b Bound) refusal() string {
	limits := []*float64{b.GteV, b.GtV, b.LteV, b.LtV}
	if !slices.ContainsFunc(limits, func(limit *float64) bool { return limit != nil }) {
		return "with no limit"
	}
	if slices.ContainsFunc(limits, func(limit *float64) bool { return limit != nil && math.IsNaN(*limit) }) {
		return "with a NaN limit"
	}
	return ""
}

// ConstraintCount reports how many leaf constraints a condition carries.
func ConstraintCount(condition any) int {
	switch v := condition.(type) {
	case nil:
		return 0
	case BlockCondition:
		n := 0
		for _, entry := range v {
			n += ConstraintCount(entry)
		}
		return n
	case Conditions:
		n := 0
		for _, entry := range v {
			n += ConstraintCount(entry)
		}
		return n
	}
	if terms, ok := termsOf(condition); ok {
		return len(terms)
	}
	if value := reflect.ValueOf(condition); value.Kind() == reflect.Bool && !value.Bool() {
		return 0
	}
	return 1
}

// The terms of an any-of: AnyOf's, or those of any slice or array.
func termsOf(want any) ([]any, bool) {
	if terms, ok := want.(anyOf); ok {
		return terms, true
	}
	value := reflect.ValueOf(want)
	if value.Kind() != reflect.Slice && value.Kind() != reflect.Array {
		return nil, false
	}
	terms := make([]any, value.Len())
	for i := range terms {
		terms[i] = value.Index(i).Interface()
	}
	return terms, true
}

func matchesStruct(condition BlockCondition, value reflect.Value, prefix string, unserved map[string]bool) bool {
	for member, want := range condition {
		if ConstraintCount(want) == 0 {
			continue
		}
		field, ok := fieldFor(value, member)
		if !ok || unserved[prefix+member] || !matchesValue(want, deref(field), prefix+member+".", unserved) {
			return false
		}
	}
	return true
}

// An ABSENT member arrives here as an invalid reflect.Value, because deref of a
// nil pointer yields one. Every branch below must therefore reject a value
// whose Kind does not match, which is what makes "not in your plan" fail a
// match rather than pass it. A new branch that skips that check would silently
// let an unserved member block a request.
func matchesValue(want any, got reflect.Value, prefix string, unserved map[string]bool) bool {
	// A term on a member the answer holds as a list (pubproxy.protocols, the
	// web rows) matches when any element matches it; compared against the list
	// itself it would never fire, and a block condition would do nothing.
	if got.Kind() == reflect.Slice || got.Kind() == reflect.Array {
		for i := 0; i < got.Len(); i++ {
			if matchesValue(want, deref(got.Index(i)), prefix, unserved) {
				return true
			}
		}
		return false
	}
	if terms, ok := termsOf(want); ok {
		for _, term := range terms {
			if matchesValue(term, got, prefix, unserved) {
				return true
			}
		}
		return false
	}
	switch w := want.(type) {
	case Bound:
		return matchesBound(w, got)
	case BlockCondition:
		if got.Kind() != reflect.Struct {
			return false
		}
		return matchesStruct(w, got, prefix, unserved)
	}
	return matchesScalar(reflect.ValueOf(want), got)
}

// Compared by kind, so a defined type (vpndetection.VerdictSpoofed, a named
// int) is its underlying value.
func matchesScalar(want, got reflect.Value) bool {
	switch want.Kind() {
	case reflect.String:
		// Providers are lowercase slugs on the wire and a caller should not
		// have to know that, so a string compares without case.
		return got.Kind() == reflect.String && strings.EqualFold(want.String(), got.String())
	case reflect.Bool:
		return got.Kind() == reflect.Bool && got.Bool() == want.Bool()
	}
	n, ok := asFloat(want)
	if !ok {
		return false
	}
	m, ok := asFloat(got)
	return ok && n == m
}

func matchesBound(bound Bound, got reflect.Value) bool {
	n, ok := asFloat(got)
	if !ok {
		return false
	}
	if bound.GteV != nil && n < *bound.GteV {
		return false
	}
	if bound.GtV != nil && n <= *bound.GtV {
		return false
	}
	if bound.LteV != nil && n > *bound.LteV {
		return false
	}
	if bound.LtV != nil && n >= *bound.LtV {
		return false
	}
	return true
}

// Looked up by JSON TAG rather than by field name, so a condition is written in
// the wire's vocabulary - the same one the shared corpus and the API docs use -
// and a Go field rename cannot silently change what a caller may write.
func fieldFor(value reflect.Value, member string) (reflect.Value, bool) {
	if value.Kind() != reflect.Struct {
		return reflect.Value{}, false
	}
	t := value.Type()
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if f.Anonymous {
			if found, ok := fieldFor(value.Field(i), member); ok {
				return found, true
			}
			continue
		}
		if tagName(f.Tag.Get("json")) == member {
			return value.Field(i), true
		}
	}
	return reflect.Value{}, false
}

func tagName(tag string) string {
	name, _, _ := strings.Cut(tag, ",")
	return name
}

func isAbsent(v reflect.Value) bool {
	return v.Kind() == reflect.Pointer && v.IsNil()
}

func deref(v reflect.Value) reflect.Value {
	if v.Kind() == reflect.Pointer {
		return v.Elem()
	}
	return v
}

func asFloat(v reflect.Value) (float64, bool) {
	switch v.Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return float64(v.Int()), true
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return float64(v.Uint()), true
	case reflect.Float32, reflect.Float64:
		return v.Float(), true
	default:
		return 0, false
	}
}
