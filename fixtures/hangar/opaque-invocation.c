/* Authored synthetic fixture. No credentials or host interaction. */
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "wait") == 0) {
        sleep(8);
        return 1;
    }
    if (argc != 3 || strcmp(argv[1], "two words") || strcmp(argv[2], "-flag"))
        return 2;
    unsigned char in[3];
    if (fread(in, 1, sizeof in, stdin) != sizeof in || in[0] != 0 ||
        in[1] != 255 || in[2] != 7 || getchar() != EOF)
        return 3;
    const unsigned char out[] = { 255, 0, 7 };
    fwrite(out, 1, sizeof out, stdout);
    fputs("synthetic director stream\n", stderr);
    return 77;
}
