#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define TICKS_PATH "/dev/ticks"

static void pause_ms(long milliseconds)
{
    struct timespec delay = {
        .tv_sec = milliseconds / 1000,
        .tv_nsec = milliseconds % 1000 * 1000000L,
    };
    while (nanosleep(&delay, &delay) == -1 && errno == EINTR) {
    }
}

static int open_ticks(int attempts)
{
    for (int attempt = 1; attempt <= attempts; ++attempt) {
        int descriptor = open(TICKS_PATH, O_RDONLY);
        if (descriptor >= 0) {
            return descriptor;
        }
        if (attempt == attempts) {
            printf("TICKS_CLIENT_OPEN_ERROR path=%s errno=%d\n", TICKS_PATH, errno);
            break;
        }
        pause_ms(100);
    }
    return -1;
}

static int sample(unsigned long *value, int attempts)
{
    int descriptor = open_ticks(attempts);
    if (descriptor < 0) {
        return 1;
    }

    char buffer[64];
    ssize_t count = read(descriptor, buffer, sizeof(buffer) - 1);
    int read_error = errno;
    close(descriptor);
    if (count < 0) {
        printf("TICKS_CLIENT_READ_ERROR errno=%d\n", read_error);
        return 1;
    }
    buffer[count] = '\0';
    if (count < 8 || strncmp(buffer, "ticks=", 6) != 0 || buffer[6] < '0' || buffer[6] > '9') {
        puts("TICKS_CLIENT_FORMAT_ERROR");
        return 1;
    }

    char *end;
    errno = 0;
    *value = strtoul(buffer + 6, &end, 10);
    if (errno || end != buffer + count - 1 || *end != '\n') {
        puts("TICKS_CLIENT_FORMAT_ERROR");
        return 1;
    }
    return 0;
}

int main(void)
{
    unsigned long first;
    unsigned long second;
    if (sample(&first, 20)) {
        return EXIT_FAILURE;
    }
    pause_ms(400);
    if (sample(&second, 5)) {
        return EXIT_FAILURE;
    }
    printf("TICKS_CLIENT_READ path=%s first=%lu second=%lu\n", TICKS_PATH, first, second);
    return second > first ? EXIT_SUCCESS : EXIT_FAILURE;
}
