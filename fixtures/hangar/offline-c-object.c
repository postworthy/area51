/* Synthetic relocatable compiler bundle entrypoint. It runs only in the
 * preprovisioned offline guest's isolated tool directory. */
#include <libtcc.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(void) {
    char source[65537];
    unsigned char buffer[4096];
    size_t used = fread(source, 1, sizeof(source), stdin);
    /* These guest paths exist outside the tool root but must not appear
     * inside it. Treat a visible host of task namespaces as test failure. */
    if (getuid() != 1000 || access("/proc/self/status", F_OK) == 0 ||
        access("/dev/vda", F_OK) == 0 || access("/workspace", F_OK) == 0)
        return 7;
    if (ferror(stdin) || used == 0 || used == sizeof(source) ||
        memchr(source, 0, used) != NULL)
        return 1;
    source[used] = 0;
    TCCState *compiler = tcc_new();
    if (!compiler)
        return 2;
    tcc_set_lib_path(compiler, "/tool");
    tcc_set_options(compiler, "-nostdinc -nostdlib");
    int ok = tcc_set_output_type(compiler, TCC_OUTPUT_OBJ) == 0 &&
             tcc_compile_string(compiler, source) == 0 &&
             tcc_output_file(compiler, "/scratch/build.o") == 0;
    tcc_delete(compiler);
    if (!ok)
        return 3;
    FILE *object = fopen("/scratch/build.o", "rb");
    if (!object)
        return 4;
    while ((used = fread(buffer, 1, sizeof(buffer), object)) != 0) {
        if (fwrite(buffer, 1, used, stdout) != used) {
            fclose(object);
            return 5;
        }
    }
    ok = !ferror(object) && fflush(stdout) == 0;
    fclose(object);
    return ok ? 0 : 6;
}
