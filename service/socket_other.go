//go:build !linux

package service

import "syscall"

func socketControl(uint32) func(string, string, syscall.RawConn) error { return nil }
