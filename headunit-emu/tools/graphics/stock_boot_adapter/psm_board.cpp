// Data for the isolated A14 FHI, VMware dual display, ES1370 and virtio pair.
// The stock process manager owns registration, checking and all recovery.
#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace {
struct StockRow {
    const char *name;
    int kind;
    const char *command;
    const char *third;
    const char *dependency;
    const char *reserved;
    int selector;
};

#include "psm_stock.inc"

constexpr std::size_t count = sizeof(stock_rows) / sizeof(stock_rows[0]);
static_assert(count == 71 && sizeof(StockRow) == 56, "A14 stock rows");

// Each effective command is a pointer to a constant string pointer. All
// unlisted indices point to the original row's command field directly.
constexpr const char *kernel = "procnto-smp-instr -h";
constexpr const char *pci = "pci-server --bus-scan-limit=0 --aspace-enable";
constexpr const char *gpu = "gpu_drv";
constexpr const char *pty = "devc-pty";
constexpr const char *screen = "gpuhighpri1 -c /dev/shmem/loaderfat/vmware/graphics-dual.conf";
constexpr const char *audio = "/sbin/io-audio -c /dev/shmem/loaderfat/audio/es1370.cfg";
constexpr const char *network = "io-pkt-v6-hc -ptcpip stacksize=8192";

constexpr const char *const *board_command(std::size_t i)
{
    switch (i) {
    case 0:  return &kernel;
    case 1:  return &pci;
    case 3:  return &gpu;
    case 6:  return &pty;
    case 12: return &screen;
    case 21: return &audio;
    case 22: return &network;
    default: return &stock_rows[i].command;
    }
}

struct BoardEntry {
    const StockRow *original;
    const char *const *command;
    int dependency_count;
};

template<std::size_t... I>
constexpr std::array<BoardEntry, count> make_board(std::index_sequence<I...>)
{
    return {{{&stock_rows[I], board_command(I), 1}...}};
}

// A constant, inspectable table used directly by the constructor. Keep
// local binding so another module cannot supply individual rows.
extern "C" {
extern const std::array<BoardEntry, count> gr86_psm_board
    __attribute__((used, visibility("hidden"))) = make_board(std::make_index_sequence<count>{});
}
}

struct ManifestDependency {
    std::string name;
    int selector;
    std::string reserved;
};

struct ManifestData {
    std::string name;
    int kind;
    std::string command;
    std::string third;
    int dependency_count;
    ManifestDependency *dependencies;
};

class Manifest {
public:
    Manifest();
    virtual ~Manifest();
    std::vector<ManifestData> *GetManifestData();
private:
    void makeManifestData();
    std::vector<ManifestData> rows;
};

static_assert(sizeof(void *) == 8 && sizeof(int) == 4, "A14 x86-64");
static_assert(sizeof(std::string) == 24 && sizeof(std::vector<ManifestData>) == 24,
              "A14 libc++");
static_assert(sizeof(Manifest) == 32 && sizeof(ManifestData) == 96 &&
              sizeof(ManifestDependency) == 56, "A14 manifest layout");

// Retain the target compiler's layout for the offline verifier.
extern "C" {
extern const std::uint32_t gr86_psm_layout[] __attribute__((used, visibility("hidden"))) = {
    sizeof(Manifest), sizeof(ManifestData), sizeof(ManifestDependency),
    sizeof(std::string), sizeof(std::vector<ManifestData>), sizeof(StockRow), sizeof(BoardEntry),
    offsetof(ManifestData, name), offsetof(ManifestData, kind), offsetof(ManifestData, command),
    offsetof(ManifestData, third), offsetof(ManifestData, dependency_count),
    offsetof(ManifestData, dependencies), offsetof(ManifestDependency, name),
    offsetof(ManifestDependency, selector), offsetof(ManifestDependency, reserved),
};
extern const char gr86_psm_profile[] __attribute__((used, visibility("hidden"))) =
    "GR86 A14 emulator FHI VMware ES1370 virtio";
}

namespace {
// A14 copies the dependency pointer when copying a row. The dependency
// objects and their two strings must survive destruction of a Manifest.
struct Dependencies {
    ManifestDependency records[count];
    Dependencies()
    {
        for (std::size_t i = 0; i < count; ++i) {
            const auto &source = *gr86_psm_board[i].original;
            records[i] = {source.dependency, source.selector, source.reserved};
        }
    }
};
}

Manifest::Manifest()
{
    makeManifestData();
}

Manifest::~Manifest() = default;

std::vector<ManifestData> *Manifest::GetManifestData()
{
    return &rows;
}

void Manifest::makeManifestData()
{
    static Dependencies dependencies;
    rows.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
        const auto &entry = gr86_psm_board[i];
        const auto &source = *entry.original;
        rows.push_back({source.name, source.kind, *entry.command, source.third,
                        entry.dependency_count, &dependencies.records[i]});
    }
}
