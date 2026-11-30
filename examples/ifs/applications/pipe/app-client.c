#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    if (argc != 2) {
        return 2;
    }
    const char *stage = argv[1];
    const int attempts = strcmp(stage, "stock-manager") == 0 ? 25 : 1;
    const struct timespec delay = {.tv_sec = 0, .tv_nsec = 100000000};
    int ends[2];
    for (int attempt = 1; pipe(ends) != 0; ++attempt) {
        const int error = errno;
        if (attempt == attempts) {
            printf("STOCK_PIPE stage=%s action=pipe errno=%d detail=%s\n", stage, error, strerror(error));
            return 1;
        }
        (void)nanosleep(&delay, NULL);
    }

    static const char payload[] = "qnx-stock-pipe";
    char received[sizeof payload - 1];
    const ssize_t written = write(ends[1], payload, sizeof received);
    (void)close(ends[1]);
    const ssize_t count = read(ends[0], received, sizeof received);
    (void)close(ends[0]);
    if (written != (ssize_t)sizeof received || count != (ssize_t)sizeof received ||
        memcmp(received, payload, sizeof received) != 0) {
        printf("STOCK_PIPE stage=%s written=%zd read=%zd equal=no\n", stage, written, count);
        return 2;
    }
    printf("STOCK_PIPE stage=%s written=%zd read=%zd equal=yes\n", stage, written, count);
    return 0;
}
