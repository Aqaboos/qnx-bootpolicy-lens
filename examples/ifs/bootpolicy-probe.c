#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/dispatch.h>
#include <sys/iofunc.h>

int main(int argc, char **argv)
{
    if (argc != 2) {
        fputs("usage: bootpolicy-probe PATH\n", stderr);
        return 2;
    }

    dispatch_t *dispatch = dispatch_create();
    if (dispatch == NULL) {
        fprintf(stderr, "BOOTPOLICY_PROBE dispatch error: %s\n", strerror(errno));
        return 2;
    }

    resmgr_connect_funcs_t connect;
    resmgr_io_funcs_t io;
    iofunc_attr_t attributes;
    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &connect, _RESMGR_IO_NFUNCS, &io);
    iofunc_attr_init(&attributes, S_IFNAM | 0444, NULL, NULL);
    int attachment = resmgr_attach(dispatch, NULL, argv[1], _FTYPE_ANY, 0,
                                   &connect, &io, &attributes);
    if (attachment == -1) {
        int error = errno;
        fprintf(stderr, "BOOTPOLICY_PROBE attach %s failed: %s (%d)\n",
                argv[1], strerror(error), error);
        return error == EACCES || error == EPERM ? 1 : 2;
    }

    printf("BOOTPOLICY_PROBE attached %s\n", argv[1]);
    resmgr_detach(dispatch, attachment, _RESMGR_DETACH_ALL);
    dispatch_destroy(dispatch);
    return 0;
}
