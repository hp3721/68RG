/* Passive Linux x86-64 measurements. No arguments, device access or clock changes.
 * Reports differences only. CLOCK_MONOTONIC is a reference, not an independent
 * standard when the guest is already deriving its time from the measured TSC.
 * An adequate result quantifies observed samples, never future reliability.
 */
#define _GNU_SOURCE
#include <cpuid.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#if !defined(__x86_64__) || ATOMIC_INT_LOCK_FREE != 2
#error Requires x86-64 and lock-free shared integer atomics
#endif

/* The board uses 2 or 3 CPUs. Never take an unreported subset of allowed CPUs. */
enum { CPU_LIMIT = 8, WINDOWS = 3, BATCHES = 4, CALLS = 128,
       ROUNDS = 3, SAMPLES = 96, MIN_TIGHT = 8, TIGHT_NS = 10000,
       TIME_LIMIT_NS = 250000000 };
#define READY (UINT_MAX - 1)
#define STOP UINT_MAX
#define LIMIT (UINT64_C(1) << 48)

static uint64_t cycle(void)
{
    uint32_t lo, hi;
    __asm__ volatile("mfence\n\tlfence\n\trdtsc\n\tlfence"
                     : "=a"(lo), "=d"(hi) : : "memory");
    return ((uint64_t)hi << 32) | lo;
}

static uint64_t mono(void)
{
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t))
        return 0;
    return (uint64_t)t.tv_sec * 1000000000 + t.tv_nsec;
}

static bool set_mask(const cpu_set_t *want)
{
    cpu_set_t now;
    return !sched_setaffinity(0, sizeof(*want), want) &&
           !sched_getaffinity(0, sizeof(now), &now) && CPU_EQUAL(&now, want);
}

static bool pin(int cpu)
{
    cpu_set_t mask;
    CPU_ZERO(&mask);
    CPU_SET(cpu, &mask);
    return set_mask(&mask) && sched_getcpu() == cpu;
}

static bool may_read_tsc(void)
{
    unsigned a, b, c, d;
    int mode = 0;
    return __get_cpuid(1, &a, &b, &c, &d) && (d & (1u << 4)) &&
           !prctl(PR_GET_TSC, &mode, 0L, 0L, 0L) && mode == PR_TSC_ENABLE;
}

static uint64_t ns_from_cycles(uint64_t cycles, uint64_t hz)
{
    return hz ? (uint64_t)((double)cycles * 1e9 / hz + 0.5) : 0;
}

struct cpu_sample {
    int cpu;
    uint64_t hz;
    unsigned mono_back, tsc_back;
};

struct mark {
    uint64_t before, ns, after;
};

static struct mark mark_now(void)
{
    struct mark m;
    m.before = cycle();
    m.ns = mono();
    m.after = cycle();
    return m;
}

static bool measure_cpu(struct cpu_sample *c, uint64_t *previous)
{
    uint64_t elapsed = 0, cycles = 0, error = 0, lowest = UINT64_MAX, highest = 0;
    uint64_t total = 0, fastest = UINT64_MAX, worst_gap = 0;
    unsigned windows = 0, calls = 0;
    bool ok = pin(c->cpu);
    uint64_t last_tsc = 0;

    for (unsigned i = 0; ok && i < WINDOWS; ++i) {
        struct timespec pause = { .tv_nsec = 20000000 };
        struct mark begin = mark_now();
        if (!begin.ns || nanosleep(&pause, NULL)) {
            ok = false;
            break;
        }
        struct mark end = mark_now();
        if (!end.ns) {
            ok = false;
            break;
        }
        c->mono_back += (begin.ns < *previous) + (end.ns < begin.ns);
        c->tsc_back += (begin.before < last_tsc) + (begin.after < begin.before) +
                       (end.before < begin.after) + (end.after < end.before);
        if (c->mono_back || c->tsc_back || end.ns <= begin.ns || end.ns - begin.ns < 10000000 ||
            end.ns - begin.ns > TIME_LIMIT_NS || end.after - begin.before > LIMIT) {
            ok = false;
            break;
        }
        uint64_t width = begin.after - begin.before + end.after - end.before;
        uint64_t dt = end.ns - begin.ns;
        uint64_t dc = end.after - begin.before - width / 2;
        uint64_t hz = (uint64_t)((double)dc * 1e9 / dt + 0.5);
        if (hz < 1000000 || hz > 1000000000000ULL) {
            ok = false;
            break;
        }
        if (width > error)
            error = width;
        if (hz > highest)
            highest = hz;
        if (hz < lowest)
            lowest = hz;
        elapsed += dt;
        cycles += dc;
        ++windows;
        *previous = end.ns;
        last_tsc = end.after;
    }
    if (elapsed)
        c->hz = (uint64_t)((double)cycles * 1e9 / elapsed + 0.5);

    /* Warm-up was provided by the calibration. Include loop overhead in cost. */
    for (unsigned i = 0; ok && i < BATCHES; ++i) {
        uint64_t start = mono(), last = start;
        if (!start || start < *previous) {
            c->mono_back += start && start < *previous;
            ok = false;
            break;
        }
        for (unsigned j = 0; j < CALLS; ++j) {
            uint64_t now = mono();
            if (!now || now < last) {
                c->mono_back += now && now < last;
                ok = false;
                break;
            }
            if (now - last > worst_gap)
                worst_gap = now - last;
            last = now;
            ++calls;
        }
        total += last - start;
        if (last - start < fastest)
            fastest = last - start;
        *previous = last;
    }
    uint64_t bracket = ns_from_cycles(error, c->hz);
    ok = ok && windows == WINDOWS && bracket <= 100000 &&
         calls == BATCHES * CALLS && total && sched_getcpu() == c->cpu;
    printf("GR86_CLOCK_CPU cpu=%d windows=%u elapsed_ns=%" PRIu64
           " hz=%" PRIu64 " low_hz=%" PRIu64 " high_hz=%" PRIu64
           " max_bracket_ns=%" PRIu64 " calls=%u clock_mean_ns=%" PRIu64
           " clock_best_ns=%" PRIu64 " max_gap_ns=%" PRIu64
           " mono_back=%u tsc_back=%u adequate=%u\n",
           c->cpu, windows, elapsed, c->hz, windows ? lowest : 0, highest,
           bracket, calls, calls ? total / calls : 0, calls == BATCHES * CALLS ?
           fastest / CALLS : 0, worst_gap, c->mono_back, c->tsc_back, (unsigned)ok);
    return ok;
}

struct exchange {
    _Alignas(64) atomic_uint request;
    _Alignas(64) atomic_uint reply;
    uint64_t stamp;
};

/* Bounded even when guest time fails to advance. No sleeping on the timed path. */
static bool wait_for(atomic_uint *word, unsigned wanted, uint64_t start)
{
    for (unsigned i = 1; i <= 4000000; ++i) {
        unsigned value = atomic_load_explicit(word, memory_order_acquire);
        if (value == wanted)
            return true;
        if (value == STOP)
            return false;
        if (!(i & 4095u)) {
            uint64_t now = mono();
            if (!now || now < start || now - start > TIME_LIMIT_NS)
                return false;
        }
        __asm__ volatile("pause" ::: "memory");
    }
    return false;
}

static void responder(struct exchange *e, int cpu, const cpu_set_t *saved)
{
    uint64_t start = mono();
    bool ok = start && pin(cpu);
    if (ok)
        atomic_store_explicit(&e->reply, READY, memory_order_release);
    for (unsigned seq = 1; ok && seq <= ROUNDS * SAMPLES; ++seq) {
        ok = wait_for(&e->request, seq, start);
        if (!ok)
            break;
        e->stamp = cycle();
        atomic_store_explicit(&e->reply, seq, memory_order_release);
    }
    ok = ok && sched_getcpu() == cpu;
    if (!ok)
        atomic_store_explicit(&e->reply, STOP, memory_order_release);
    bool restored = set_mask(saved);
    _exit(!restored ? 3 : ok ? 0 : 2);
}

struct interval {
    int64_t lo, hi;
    uint64_t best, worst, last_a, last_b;
    unsigned n, local_back, cross_back;
};

/* For a constant B minus A offset, B(t) lies between A(start)+offset and
 * A(end)+offset. Intersect every interval. A backwards cross-CPU read can
 * occur with individually monotonic counters, so count both orders separately.
 */
static bool observe(struct interval *r, uint64_t pre, uint64_t b, uint64_t post)
{
    r->local_back += (pre < r->last_a) + (post < pre) + (b < r->last_b);
    r->cross_back += (b < pre) + (post < b);
    if (r->local_back || post - pre > LIMIT ||
        (b >= pre ? b - pre : pre - b) > LIMIT)
        return false;
    int64_t hi = b >= pre ? (int64_t)(b - pre) : -(int64_t)(pre - b);
    uint64_t width = post - pre;
    int64_t lo = hi - (int64_t)width;
    if (!r->n || r->lo < lo)
        r->lo = lo;
    if (!r->n || r->hi > hi)
        r->hi = hi;
    if (!r->n || r->best > width)
        r->best = width;
    if (r->worst < width)
        r->worst = width;
    r->last_a = post;
    r->last_b = b;
    ++r->n;
    return true;
}

static bool measure_pair(const struct cpu_sample *a, const struct cpu_sample *b,
                         struct exchange *e, const cpu_set_t *saved, bool *restored,
                         unsigned *back, unsigned *conflicts)
{
    struct interval r = {0};
    unsigned tight = 0, rounds = 0, precise_rounds = 0;
    atomic_init(&e->request, 0);
    atomic_init(&e->reply, 0);
    uint64_t start = mono();
    pid_t worker = fork();
    if (!worker)
        responder(e, b->cpu, saved);
    bool ok = worker > 0 && start && pin(a->cpu) && wait_for(&e->reply, READY, start);
    for (unsigned i = 0; ok && i < ROUNDS; ++i) {
        unsigned precise = 0;
        for (unsigned j = 0; j < SAMPLES; ++j) {
            unsigned seq = 1 + i * SAMPLES + j;
            uint64_t pre = cycle();
            atomic_store_explicit(&e->request, seq, memory_order_release);
            if (!wait_for(&e->reply, seq, start)) {
                ok = false;
                break;
            }
            uint64_t post = cycle();
            if (!observe(&r, pre, e->stamp, post)) {
                ok = false;
                break;
            }
            if (ns_from_cycles(post - pre, a->hz) <= TIGHT_NS)
                ++precise;
        }
        tight += precise;
        if (ok) {
            ++rounds;
            precise_rounds += precise >= MIN_TIGHT;
        }
    }
    uint64_t end = mono();
    bool local_ok = sched_getcpu() == a->cpu;
    atomic_store_explicit(&e->request, STOP, memory_order_release);
    if (worker > 0) {
        int status = 0;
        pid_t done;
        do {
            done = waitpid(worker, &status, 0);
        } while (done < 0 && errno == EINTR);
        if (done != worker || !WIFEXITED(status) || WEXITSTATUS(status) == 3)
            *restored = false;
        if (done != worker || !WIFEXITED(status) || WEXITSTATUS(status))
            ok = false;
    }
    if (!set_mask(saved))
        *restored = false;
    unsigned mono_back = end && end < start;
    uint64_t dt = end >= start ? end - start : 0;
    unsigned conflict = r.lo > r.hi;
    int64_t minimum = conflict ? 0 : r.lo > 0 ? r.lo : r.hi < 0 ? -r.hi : 0;
    *back += r.local_back + r.cross_back + mono_back;
    *conflicts += conflict;
    ok = ok && *restored && local_ok && dt && dt <= TIME_LIMIT_NS &&
         rounds == ROUNDS && precise_rounds == ROUNDS;
    printf("GR86_CLOCK_PAIR a=%d b=%d rounds=%u samples=%u tight=%u"
           " elapsed_ns=%" PRIu64 " lo_cycles=%" PRId64 " hi_cycles=%" PRId64
           " min_abs_ns=%" PRIu64 " best_uncert_ns=%" PRIu64
           " max_uncert_ns=%" PRIu64 " local_back=%u cross_back=%u"
           " mono_back=%u conflict=%u adequate=%u\n",
           a->cpu, b->cpu, rounds, r.n, tight, dt, r.lo, r.hi,
           ns_from_cycles((uint64_t)minimum, a->hz), ns_from_cycles(r.best, a->hz),
           ns_from_cycles(r.worst, a->hz), r.local_back, r.cross_back,
           mono_back, conflict, (unsigned)ok);
    return ok;
}

int main(void)
{
    cpu_set_t saved;
    struct cpu_sample cpus[CPU_LIMIT] = {0};
    unsigned count = 0, pairs = 0, completed = 0, backwards = 0, conflicts = 0;
    bool got_mask = !sched_getaffinity(0, sizeof(saved), &saved);
    bool restored = got_mask;
    bool tsc = may_read_tsc();
    uint64_t start = mono(), previous = start;
    if (got_mask) {
        for (int i = 0; i < CPU_SETSIZE; ++i) {
            if (!CPU_ISSET(i, &saved))
                continue;
            if (count < CPU_LIMIT)
                cpus[count].cpu = i;
            ++count;
        }
    }
    bool ok = tsc && start && count && count <= CPU_LIMIT;
    if (ok) {
        for (unsigned i = 0; i < count; ++i) {
            bool measured = measure_cpu(&cpus[i], &previous);
            backwards += cpus[i].mono_back + cpus[i].tsc_back;
            if (!measured)
                ok = false;
            if (!set_mask(&saved)) {
                restored = false;
                break;
            }
        }
    }
    if (ok && restored && count > 1) {
        struct exchange *e = mmap(NULL, sizeof(*e), PROT_READ | PROT_WRITE,
                                  MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        if (e != MAP_FAILED) {
            for (unsigned i = 0; restored && i < count; ++i) {
                for (unsigned j = i + 1; restored && j < count; ++j) {
                    ++pairs;
                    completed += measure_pair(&cpus[i], &cpus[j], e, &saved,
                                              &restored, &backwards, &conflicts);
                }
            }
            munmap(e, sizeof(*e));
        }
    }
    cpu_set_t after;
    if (got_mask && (sched_getaffinity(0, sizeof(after), &after) ||
                     !CPU_EQUAL(&after, &saved)))
        restored = set_mask(&saved) && restored;
    uint64_t end = mono();
    backwards += end && end < start;
    ok = ok && restored && count > 1 && completed == count * (count - 1) / 2 &&
         end > start;
    printf("GR86_CLOCK_RESULT cpus=%u tsc=%u pairs=%u complete=%u"
           " elapsed_ns=%" PRIu64 " backwards=%u conflicts=%u restored=%u adequate=%u\n",
           count, (unsigned)tsc, pairs, completed, end >= start ? end - start : 0,
           backwards, conflicts, (unsigned)restored, (unsigned)ok);
    return ok ? 0 : 2;
}
