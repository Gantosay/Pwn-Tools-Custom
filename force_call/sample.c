/*
 * sample.c — minimal test target for force_call.py
 *
 * Mimics the classic CTF pattern: main() never calls the "interesting"
 * functions below. They exist in the binary, fully compiled, but are
 * unreachable through the program's own normal control flow.
 */
#include <stdio.h>
#include <unistd.h>

void hidden_win(int code) {
    printf("WIN CALLED with code=%d\n", code);
    fflush(stdout);
}

void hidden_shell(const char *cmd) {
    printf("SHELL CALLED with cmd=%s\n", cmd);
    fflush(stdout);
}

int main(void) {
    printf("Nope, nothing to see here.\n");
    fflush(stdout);
    return 0;
}
