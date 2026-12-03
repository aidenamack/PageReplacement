#include <iostream>
#include <string>
#include <cstring>
#include <unistd.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/errno.h>
#include <sys/user.h>
#include <linux/ptrace.h>

static void usage(const char* prog) {
    std::fprintf(stderr,
        "Usage: %s [-p fifo|lru|clock|lfu] [-v] <executable> [args...]\n", prog);
}

int main(int argc, char* argv[]) {
    std::string policy = "fifo";
    int verbosity = 0;
    int opt;
    while ((opt = getopt(argc, argv, "+p:v")) != -1) {
        switch (opt) {
            case 'p':
                policy = optarg;
                if (policy != "fifo" && policy != "lru" &&
                    policy != "clock" && policy != "lfu") {
                    std::fprintf(stderr, "Unknown page replacement policy: %s\n", optarg);
                    usage(argv[0]);
                    return 1;
                }
                break;
            case 'v':
                verbosity++;
                break;
            default:
                usage(argv[0]);
                return 1;
        }
    }

    // Everything from optind onward is the tracee: its name plus its arguments.
    if (optind >= argc) {
        std::fprintf(stderr, "Missing executable name\n");
        usage(argv[0]);
        return 1;
    }
    char** tracee_args = &argv[optind];   

    pid_t ch_pid = fork();
    if (ch_pid == 0) {
        // Tell parent to trace this process
        ptrace(static_cast<__ptrace_request>(PTRACE_TRACEME), getpid(), nullptr, nullptr);
        raise(SIGSTOP); // stop myself so the parent can start tracing
        execvp(tracee_args[0], tracee_args);
        perror("execvp");
        _exit(127);
    } else {
        user_regs_struct regs;
        long page_size = sysconf(_SC_PAGESIZE);

        wait(nullptr);
        perror("After first wait in parent");
        ptrace((__ptrace_request) PTRACE_SETOPTIONS, ch_pid, nullptr, PTRACE_O_TRACESYSGOOD);
        perror("After PTRACE_SETOPTIONS");
        ptrace((__ptrace_request) PTRACE_SINGLESTEP, ch_pid, nullptr, nullptr);
        perror("After PTRACE_SINGLESTEP");
        while(true) {
            pid_t who = wait(nullptr);
            if (errno)
                perror("After parent wait in loop");
            if (who == -1 || errno) break;

            ptrace((__ptrace_request) PTRACE_GETREGS, ch_pid, nullptr, &regs);
            if (errno)
                perror("After GETREGS");

            unsigned long long mem_addr = regs.rip;
            unsigned long long page_num = mem_addr / page_size;
            std::printf("Instruction address: 0x%llx  Page number: 0x%llx\n", mem_addr, page_num);

            ptrace((__ptrace_request) PTRACE_SINGLESTEP, ch_pid, nullptr, nullptr);
        }
        std::cout << "From Parent" << std::endl;
    }
    return 0;
}