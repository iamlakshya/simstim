package client

import (
	"reflect"
	"time"
)

var timeValueType = reflect.TypeOf(time.Time{})

// HostsEqual reports whether two Host entries have the same fields, treating
// empty and nil slices or maps as equal across every nested struct.
func HostsEqual(a, b Host) bool {
	return valuesEqualNilEmpty(reflect.ValueOf(a), reflect.ValueOf(b))
}

func valuesEqualNilEmpty(a, b reflect.Value) bool {
	if !a.IsValid() || !b.IsValid() {
		return !a.IsValid() && !b.IsValid()
	}
	if a.Type() != b.Type() {
		return false
	}
	switch a.Kind() {
	case reflect.Pointer, reflect.Interface:
		return ptrOrIfaceEqualNilEmpty(a, b)
	case reflect.Slice, reflect.Array:
		return seqEqualNilEmpty(a, b)
	case reflect.Map:
		return mapsEqualNilEmpty(a, b)
	case reflect.Struct:
		return structsEqualNilEmpty(a, b)
	case reflect.Bool:
		return a.Bool() == b.Bool()
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return a.Int() == b.Int()
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return a.Uint() == b.Uint()
	case reflect.Float32, reflect.Float64:
		return a.Float() == b.Float()
	case reflect.String:
		return a.String() == b.String()
	default:
		return reflect.DeepEqual(a.Interface(), b.Interface())
	}
}

func ptrOrIfaceEqualNilEmpty(a, b reflect.Value) bool {
	if a.IsNil() || b.IsNil() {
		return a.IsNil() && b.IsNil()
	}
	return valuesEqualNilEmpty(a.Elem(), b.Elem())
}

func seqEqualNilEmpty(a, b reflect.Value) bool {
	if a.Len() != b.Len() {
		return false
	}
	for i := range a.Len() {
		if !valuesEqualNilEmpty(a.Index(i), b.Index(i)) {
			return false
		}
	}
	return true
}

func mapsEqualNilEmpty(a, b reflect.Value) bool {
	if a.Len() != b.Len() {
		return false
	}
	iter := a.MapRange()
	for iter.Next() {
		bv := b.MapIndex(iter.Key())
		if !bv.IsValid() || !valuesEqualNilEmpty(iter.Value(), bv) {
			return false
		}
	}
	return true
}

func structsEqualNilEmpty(a, b reflect.Value) bool {
	if a.Type() == timeValueType {
		return a.Interface().(time.Time).Equal(b.Interface().(time.Time))
	}
	for i := range a.NumField() {
		if !valuesEqualNilEmpty(a.Field(i), b.Field(i)) {
			return false
		}
	}
	return true
}
