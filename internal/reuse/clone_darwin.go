package reuse

/*
#include <fcntl.h>
#include <stdlib.h>
#include <sys/clonefile.h>
*/
import "C"

import (
	"errors"
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

func cloneFile(in *os.File, dst string) error {
	name := C.CString(dst)
	defer C.free(unsafe.Pointer(name))
	rc, err := C.fclonefileat(C.int(in.Fd()), C.AT_FDCWD, name, C.CLONE_NOOWNERCOPY)
	runtime.KeepAlive(in)
	if rc == 0 {
		return nil
	}
	switch err {
	case syscall.ENOTSUP, syscall.EXDEV, syscall.ENOSYS, syscall.EINVAL:
		return errors.ErrUnsupported
	}
	return err
}
