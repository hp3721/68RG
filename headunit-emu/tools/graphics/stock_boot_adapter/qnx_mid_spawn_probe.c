/* Emulator-only, diagnostic MIDDraw launcher for the unchanged A14 binary.
 * Reports exact posix_spawn result/errno and child wait status. It forwards
 * the stock no-argument launch and sets only the same VMware process-scoped
 * environment used by the successful isolated MIDDraw test.
 */
#include <errno.h>
#include <fcntl.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

static const char target[] = "/usr/local/base/usr/bin/MIDDraw";
static const char log_path[] = "/dev/shmem/platform/gr86_mid_wrapper.log";

static int set_child_env(const char *mode)
{
    static const struct { const char *name, *value; } values[] = {
        {"GRAPHICS_ROOT", "/dev/shmem/loaderfat/vmware"},
        {"GRAPHICS_CONF", "graphics-display2.conf"},
        {"LD_LIBRARY_PATH", "/dev/shmem/loaderfat/vmware:/lib:/usr/lib:/lib/dll:/lib/dll/pci:/base/usr/lib"},
    };
    size_t index;
    for (index = 0; index < sizeof(values) / sizeof(values[0]); ++index) {
        if (setenv(values[index].name, values[index].value, 1) != 0) {
            printf("GR86_SPAWN_ENV_FAIL index=%lu errno=%d\n",
                   (unsigned long)index, errno);
            return -1;
        }
    }
    if (unsetenv("LD_PRELOAD") != 0 || unsetenv("LD_DEBUG") != 0 ||
        unsetenv("LD_DEBUG_OUTPUT") != 0 || unsetenv("GR86_TRACE_TAG") != 0) {
        printf("GR86_SPAWN_ENV_UNSET_FAIL errno=%d\n", errno);
        return -1;
    }
    if (strcmp(mode, "egl2") == 0) {
        if (setenv("LD_PRELOAD",
                   "/dev/shmem/loaderfat/vmware/libgr86-meter-egl2-probe.so", 1) != 0) {
            printf("GR86_SPAWN_EGL2_ENV_FAIL errno=%d\n", errno);
            return -1;
        }
    } else if (strcmp(mode, "none") != 0) {
        printf("GR86_SPAWN_MODE_INVALID\n");
        return -1;
    }
    printf("GR86_SPAWN_MODE=%s\n", mode);
    return 0;
}

int main(int argc, char **argv)
{
    struct stat st;
    posix_spawn_file_actions_t actions;
    char **child_argv;
    pid_t child = -1;
    int result, status, saved_errno, index;
    unsigned char magic[4] = {0};
    int fd;
    const char *mode;

    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc == 2 && strcmp(argv[1], "--selftest") == 0) {
        printf("GR86_SPAWN_SELFTEST=main pid=%ld\n", (long)getpid());
        return 0;
    }
    result = stat(target, &st);
    saved_errno = errno;
    printf("GR86_SPAWN_TARGET_STAT result=%d errno=%d mode=%o uid=%lu gid=%lu size=%lld\n",
           result, saved_errno, result == 0 ? (unsigned)(st.st_mode & 07777) : 0,
           result == 0 ? (unsigned long)st.st_uid : 0,
           result == 0 ? (unsigned long)st.st_gid : 0,
           result == 0 ? (long long)st.st_size : -1LL);
    if (result != 0) return 125;
    fd = open(target, O_RDONLY);
    if (fd < 0) {
        printf("GR86_SPAWN_TARGET_OPEN errno=%d\n", errno);
        return 125;
    }
    result = (int)read(fd, magic, sizeof(magic));
    saved_errno = errno;
    close(fd);
    printf("GR86_SPAWN_TARGET_MAGIC bytes=%d value=%02x%02x%02x%02x errno=%d\n",
           result, magic[0], magic[1], magic[2], magic[3], saved_errno);
    if (result != 4 || memcmp(magic, "\177ELF", 4) != 0) return 125;
    mode = getenv("GR86_SPAWN_MODE");
    if (mode == NULL || set_child_env(mode) != 0) return 125;

    child_argv = calloc((size_t)argc + 1, sizeof(*child_argv));
    if (!child_argv) {
        printf("GR86_SPAWN_ARGV_ALLOC errno=%d\n", errno);
        return 125;
    }
    child_argv[0] = (char *)target;
    for (index = 1; index < argc; ++index) child_argv[index] = argv[index];

    result = posix_spawn_file_actions_init(&actions);
    if (result != 0) {
        printf("GR86_SPAWN_ACTIONS_INIT result=%d errno=%d\n", result, errno);
        free(child_argv);
        return 125;
    }
    result = posix_spawn_file_actions_addopen(&actions, 1, log_path,
                                              O_WRONLY | O_CREAT | O_APPEND, 0666);
    if (result == 0)
        result = posix_spawn_file_actions_addopen(&actions, 2, log_path,
                                                  O_WRONLY | O_CREAT | O_APPEND, 0666);
    if (result != 0) {
        printf("GR86_SPAWN_ACTIONS_OPEN result=%d errno=%d\n", result, errno);
        posix_spawn_file_actions_destroy(&actions);
        free(child_argv);
        return 125;
    }

    errno = 0;
    result = posix_spawn(&child, target, &actions, NULL, child_argv, environ);
    saved_errno = errno;
    printf("GR86_POSIX_SPAWN result=%d errno=%d child=%ld\n",
           result, saved_errno, (long)child);
    posix_spawn_file_actions_destroy(&actions);
    free(child_argv);
    if (result != 0) return 126;

    do {
        result = waitpid(child, &status, 0);
    } while (result < 0 && errno == EINTR);
    saved_errno = errno;
    if (result < 0) {
        printf("GR86_WAITPID result=%d errno=%d\n", result, saved_errno);
        return 125;
    }
    if (WIFEXITED(status)) {
        printf("GR86_CHILD_EXIT status=%d\n", WEXITSTATUS(status));
        return WEXITSTATUS(status);
    }
    if (WIFSIGNALED(status)) {
        printf("GR86_CHILD_SIGNAL signal=%d\n", WTERMSIG(status));
        return 128 + WTERMSIG(status);
    }
    printf("GR86_CHILD_OTHER_STATUS raw=%d\n", status);
    return 125;
}
