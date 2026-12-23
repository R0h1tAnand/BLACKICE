/* A deliberately vulnerable stand-in for a driver's IOCTL dispatcher, for fuzzing practice.
 * Input: 4 byte control code, then the request buffer.
 *   gcc -g -fsanitize=address,undefined -o ioctl_parser targets/ioctl_parser.c
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void handle_echo(const unsigned char *in, size_t length) {
    char local[32];
    if (length == 0) return;
    memcpy(local, in, length); /* bug: length is never checked against local */
    fwrite(local, 1, 1, stdout);
}

static void handle_record(const unsigned char *in, size_t length) {
    if (length < 1) return;
    unsigned char *copy = malloc(length);
    memcpy(copy, in, length);
    unsigned declared = copy[0];
    if (declared) putchar(copy[declared]); /* bug: trusts the declared length */
    free(copy);
}

int main(void) {
    static unsigned char buffer[8192];
    size_t length = fread(buffer, 1, sizeof buffer, stdin);
    if (length < 4) return 0;
    switch (buffer[0] % 4) {
    case 1: handle_echo(buffer + 4, length - 4); break;
    case 2: handle_record(buffer + 4, length - 4); break;
    default: break;
    }
    return 0;
}
