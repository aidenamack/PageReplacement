#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/user.h>

// page structure for each frame in memory
typedef struct {
    unsigned long long page;
    unsigned long long count;
    unsigned long long stamp; 
    int ref;
} Frame;

// global variables for the page replacement simulation
static Frame *frames = NULL;
static size_t max_frames = 0;
static size_t used = 0;             /* frames currently filled */
static size_t head = 0;             /* FIFO: index of oldest page */
static size_t hand = 0;             /* Clock: hand position */
static unsigned long long tick = 0; /* logical time */

// find the index of a page in the frames array, or -1 if not found
static long find_page(unsigned long long page) {
    for (size_t i = 0; i < used; i++)
        if (frames[i].page == page) return (long)i;
    return -1;
}

// FIFO page replacement policy
static int fifo_access(unsigned long long page) {
    if (find_page(page) >= 0) return 0;
    if (used < max_frames) {
        frames[(head + used) % max_frames].page = page;
        used++;
    } else {
        frames[head].page = page;
        head = (head + 1) % max_frames;
    }
    return 1;
}

// LRU page replacement policy
static int lru_access(unsigned long long page) {
    long i = find_page(page);
    tick++;
    if (i >= 0) {
        frames[i].stamp = tick;
        return 0;
    }
    if (used < max_frames) {
        frames[used].page = page;
        frames[used].stamp = tick;
        used++;
    } else {
        size_t victim = 0;
        for (size_t j = 1; j < used; j++)
            if (frames[j].stamp < frames[victim].stamp) victim = j;
        frames[victim].page = page;
        frames[victim].stamp = tick;
    }
    return 1;
}

// Clock page replacement policy
static int clock_access(unsigned long long page) {
    long i = find_page(page);
    if (i >= 0) {
        frames[i].ref = 1;
        return 0;
    }
    if (used < max_frames) {
        frames[used].page = page;
        frames[used].ref = 1;
        used++;
        return 1;
    }
    while (frames[hand].ref) {
        frames[hand].ref = 0;
        hand = (hand + 1) % used;
    }
    frames[hand].page = page;
    frames[hand].ref = 1;
    hand = (hand + 1) % used;
    return 1;
}

// LFU page replacement policy
static int lfu_access(unsigned long long page) {
    long i = find_page(page);
    tick++;
    if (i >= 0) {
        frames[i].count++;
        return 0;
    }
    if (used < max_frames) {
        frames[used].page = page;
        frames[used].count = 1;
        frames[used].stamp = tick;
        used++;
    } else {
        size_t victim = 0;
        for (size_t j = 1; j < used; j++) {
            if (frames[j].count < frames[victim].count ||
                (frames[j].count == frames[victim].count &&
                 frames[j].stamp < frames[victim].stamp))
                victim = j;
        }
        frames[victim].page = page;
        frames[victim].count = 1;
        frames[victim].stamp = tick;
    }
    return 1;
}

// Print usage information
static void usage(const char *prog) {
    fprintf(stderr,
        "Usage: %s [-p fifo|lru|clock|lfu] [-n NNNN] [-v] [-q] <executable> [args...]\n"
        "  -p  replacement policy (default fifo)\n"
        "  -n  max page allocation for the process (default 10)\n"
        "  -v  show every traced address (default: only when the page changes)\n"
        "  -q  quiet: show only the summary report\n", prog);
}


int main(int argc, char *argv[]) {
    // default values
    const char *policy_name = "fifo";
    long max_pages = 10;
    int verbose = 0, quiet = 0;

    // parse command-line arguments
    int opt;
    while ((opt = getopt(argc, argv, "+p:n:vq")) != -1) {
        switch (opt) {
            case 'p': policy_name = optarg; break;
            case 'n': max_pages = atol(optarg); break;
            case 'v': verbose = 1; break;
            case 'q': quiet = 1; break;
            default: usage(argv[0]); return 1;
        }
    }

    // validate arguments
    // check that max_pages is positive
    if (max_pages <= 0) {
        fprintf(stderr, "-n must be a positive number\n");
        return 1;
    }

    // check that a tracee executable is provided
    if (optind >= argc) {
        fprintf(stderr, "Missing executable name\n");
        usage(argv[0]);
        return 1;
    }

    // get the tracee arguments
    char **tracee_args = &argv[optind];

    int (*access_fn)(unsigned long long) = NULL;
    if      (strcmp(policy_name, "fifo")  == 0) access_fn = fifo_access;
    else if (strcmp(policy_name, "lru")   == 0) access_fn = lru_access;
    else if (strcmp(policy_name, "clock") == 0) access_fn = clock_access;
    else if (strcmp(policy_name, "lfu")   == 0) access_fn = lfu_access;
    else {
        fprintf(stderr, "Unknown page replacement policy: %s\n", policy_name);
        usage(argv[0]);
        return 1;
    }

    // allocate memory for the frames
    max_frames = (size_t)max_pages;
    frames = calloc(max_frames, sizeof(Frame));
    if (!frames) {
        perror("calloc");
        return 1;
    }

    // fork a child process to run the tracee
    pid_t ch_pid = fork();
    if (ch_pid == 0) {
        ptrace(PTRACE_TRACEME, 0, NULL, NULL);
        raise(SIGSTOP);
        execvp(tracee_args[0], tracee_args);
        perror("execvp");
        _exit(127);
    }

    // parent process: trace the child
    long page_size = sysconf(_SC_PAGESIZE);
    unsigned long long instructions = 0, faults = 0;
    unsigned long long prev_page = ~0ULL;
    struct user_regs_struct regs;
    int status;

    // wait for the child to stop
    waitpid(ch_pid, &status, 0);
    ptrace(PTRACE_SETOPTIONS, ch_pid, NULL, PTRACE_O_TRACESYSGOOD);
    ptrace(PTRACE_SINGLESTEP, ch_pid, NULL, NULL);

    // main tracing loop
    while (1) {
        // wait for the child to stop again
        if (waitpid(ch_pid, &status, 0) == -1) break;
        if (WIFEXITED(status) || WIFSIGNALED(status)) break;

        // get the child's registers to find the instruction pointer
        ptrace(PTRACE_GETREGS, ch_pid, NULL, &regs);
        unsigned long long mem_addr = regs.rip;
        unsigned long long page_num = mem_addr / page_size;

        // update instruction count and check for page fault
        instructions++;
        int fault = access_fn(page_num);
        if (fault) faults++;

        // print tracing information based on verbosity and quiet flags
        if (quiet) {
            if (fault)
                printf("Page Fault #%llu at %llx\n", faults, mem_addr);
        } else if (page_num != prev_page) {
            printf("[%llu/%llu] At: 0x%llx  Page: 0x%llx\n",
                   instructions, faults, mem_addr, page_num);
        } else if (verbose) {
            printf("[%llu/%llu] At: 0x%llx\n",
                   instructions, faults, mem_addr);
        }
        prev_page = page_num;

        // single-step the child process
        int sig = WSTOPSIG(status);
        ptrace(PTRACE_SINGLESTEP, ch_pid, NULL,
               (sig == SIGTRAP) ? 0 : (void *)(long)sig);
    }

    // print summary report
    printf("\n--- vmtrace summary ---\n");
    printf("Policy:              %s (max %ld pages)\n", policy_name, max_pages);
    printf("Traced instructions: %llu\n", instructions);
    printf("Total page faults:   %llu\n", faults);

    free(frames);
    return 0;
}