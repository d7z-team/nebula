//go:build !linux

package service

import "syscall"

func socketControl(uint32, string) func(string, string, syscall.RawConn) error { return nil }
