/* Emulator-only first-fault observer. Attach after stock Weston is ready. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

static void marker(const char *message)
{
    FILE *out = fopen("/dev/ttyS0", "w");
    if (out) { fprintf(out, "GR86_WESTON_TRACE=%s\n", message); fclose(out); }
}

static void module_for(pid_t tid, unsigned long long rip, char *name,
                       size_t capacity, unsigned long long *offset)
{
    char filename[64], line[4096];
    snprintf(filename, sizeof filename, "/proc/%ld/maps", (long)tid);
    FILE *maps = fopen(filename, "r");
    if (!maps) return;
    while (fgets(line, sizeof line, maps)) {
        unsigned long long start, end, base;
        char permissions[5] = {0}, path[2048] = {0};
        if (sscanf(line, "%llx-%llx %4s %llx %*s %*s %2047[^\n]",
                   &start, &end, permissions, &base, path) < 4) continue;
        if (rip < start || rip >= end) continue;
        *offset = base + rip - start;
        const char *slash = strrchr(path, '/');
        const char *short_name = slash ? slash + 1 : path;
        if (!*short_name) short_name = "anonymous";
        snprintf(name, capacity, "%.*s", (int)capacity - 1, short_name);
        break;
    }
    fclose(maps);
}

static int record_fault(pid_t tid)
{
    struct user_regs_struct regs;
    siginfo_t info;
    if (ptrace(PTRACE_GETREGS, tid, 0, &regs) ||
        ptrace(PTRACE_GETSIGINFO, tid, 0, &info)) {
        marker("read_fault_failed");
        return 1;
    }
    char name[128] = "unknown";
    unsigned long long offset = 0;
    module_for(tid, regs.rip, name, sizeof name, &offset);
    const char *report = getenv("GR86_WESTON_FAULT_REPORT");
    if (!report) report = "/log/gr86-weston-first-fault.txt";
    FILE *out = fopen(report, "wx");
    if (!out) { marker("open_report_failed"); return 1; }
    fprintf(out, "rip=0x%llx addr=%p code=%d module=%s offset=0x%llx\n",
            (unsigned long long)regs.rip, info.si_addr, info.si_code,
            name, offset);
    fflush(out);
    fsync(fileno(out));
    fclose(out);
    marker("captured");
    return 0;
}

static int attach_threads(pid_t leader)
{
    char path[64];
    snprintf(path, sizeof path, "/proc/%ld/task", (long)leader);
    DIR *tasks = opendir(path);
    if (!tasks) return -1;
    int attached = 0;
    struct dirent *entry;
    while ((entry = readdir(tasks))) {
        char *end;
        long id = strtol(entry->d_name, &end, 10);
        if (*end || id <= 0) continue;
        if (ptrace(PTRACE_SEIZE, (pid_t)id, 0,
                   (void *)(uintptr_t)PTRACE_O_TRACECLONE) == 0)
            attached++;
    }
    closedir(tasks);
    return attached;
}

int main(int argc, char **argv)
{
    if (argc != 2) return 2;
    char *end;
    long leader = strtol(argv[1], &end, 10);
    if (*end || leader <= 0 || leader > INT32_MAX) return 2;
    int live = attach_threads((pid_t)leader);
    if (live <= 0) { marker("attach_failed"); return 1; }
    marker("attached");
    while (live > 0) {
        int status;
        pid_t tid = waitpid(-1, &status, __WALL);
        if (tid < 0) {
            if (errno == EINTR) continue;
            marker("wait_failed");
            return 1;
        }
        if (WIFEXITED(status) || WIFSIGNALED(status)) { live--; continue; }
        if (!WIFSTOPPED(status)) continue;
        int signal_number = WSTOPSIG(status);
        unsigned int event = (unsigned int)status >> 16;
        if (signal_number == SIGSEGV && event == 0) {
            int result = record_fault(tid);
            if (ptrace(PTRACE_DETACH, tid, 0, (void *)(uintptr_t)SIGSEGV))
                marker("detach_failed");
            return result;
        }
        if (event == PTRACE_EVENT_CLONE) {
            unsigned long new_tid = 0;
            if (!ptrace(PTRACE_GETEVENTMSG, tid, 0, &new_tid) && new_tid)
                live++;
        }
        int deliver = event || signal_number == SIGSTOP || signal_number == SIGTRAP
                      ? 0 : signal_number;
        if (ptrace(PTRACE_CONT, tid, 0, (void *)(uintptr_t)deliver)) {
            marker("continue_failed");
            return 1;
        }
    }
    marker("exited_without_fault");
    return 0;
}
