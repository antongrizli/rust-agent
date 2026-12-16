/* Linux host preflight. Count only our own synthetic calls, without sampling. */
#define _GNU_SOURCE
#include <errno.h>
#include <inttypes.h>
#include <linux/perf_event.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

static volatile unsigned calls;
__attribute__((noinline)) static void tick(void) { ++calls; }

static int counter(struct perf_event_attr *attr, const char *label)
{
    attr->size = sizeof(*attr);
    attr->exclude_kernel = 1;
    attr->exclude_hv = 1;
    int fd = syscall(SYS_perf_event_open, attr, 0, -1, -1, 0);
    if (fd < 0)
        fprintf(stderr, "%s unavailable: %s\n", label, strerror(errno));
    return fd;
}

int main(void)
{
    struct perf_event_attr clock = {
        .type = PERF_TYPE_SOFTWARE, .config = PERF_COUNT_SW_TASK_CLOCK
    };
    int timer = counter(&clock, "task-clock");
    if (timer >= 0) {
        puts("task-clock available");
        close(timer);
    }
    FILE *type = fopen("/sys/bus/event_source/devices/uprobe/type", "r");
    unsigned pmu;
    if (!type || fscanf(type, "%u", &pmu) != 1) {
        fputs("uprobe PMU unavailable\n", stderr);
        return 2;
    }
    fclose(type);
    /* Resolve only this executable's local test function, including PIE builds. */
    FILE *maps = fopen("/proc/self/maps", "r");
    if (!maps) return 1;
    char line[1024];
    uintptr_t pc = (uintptr_t)tick, start, end, offset;
    int fd = -1;
    while (fgets(line, sizeof(line), maps)) {
        if (sscanf(line, "%" SCNxPTR "-%" SCNxPTR " %*s %" SCNxPTR,
                   &start, &end, &offset) != 3 || pc < start || pc >= end)
            continue;
        struct perf_event_attr probe = {
            .type = pmu, .config1 = (uintptr_t)"/proc/self/exe",
            .config2 = offset + (pc - start)
        };
        fd = counter(&probe, "self-uprobe");
        fclose(maps);
        if (fd < 0) return 2;
        break;
    }
    if (fd < 0) {
        fputs("self mapping missing\n", stderr);
        fclose(maps);
        return 1;
    }
    for (unsigned i = 0; i < 32; ++i) tick();
    uint64_t count;
    ssize_t n = read(fd, &count, sizeof(count));
    close(fd);
    if (n != sizeof(count)) {
        fputs("self-uprobe read failed\n", stderr);
        return 1;
    }
    printf("self-uprobe %" PRIu64 "/%u\n", count, calls);
    return count == 32 && calls == 32 ? 0 : 1;
}
