// SPDX-License-Identifier: MIT
// adraw capability test. Packaged with the Setting applet's signed policy so
// the process has adraw:a/pl:u/disp:s without an AM applet role.
#include <stdio.h>
#include <switch.h>

static void log_line(const char* text) {
    FILE* file = fopen("/kaihen/overlay-adraw.txt", "a");
    if (file) { fputs(text, file); fputc('\n', file); fclose(file); }
}

static void log_result(const char* what, Result rc) {
    char line[96];
    snprintf(line, sizeof(line), "%s rc=0x%08x", what, rc);
    log_line(line);
}

int main(void) {
    fsdevMountSdmc();
    log_line("overlay start");
    Result rc = smInitialize();
    log_result("smInitialize", rc);
    if (R_FAILED(rc))
        return 0;

    Service adraw = {};
    rc = smGetService(&adraw, "adraw:a");
    log_result("smGetService adraw:a", rc);
    if (R_SUCCEEDED(rc)) {
        u64 pid = 0;
        rc = svcGetProcessId(&pid, CUR_PROCESS_HANDLE);
        log_result("svcGetProcessId", rc);
        char line[96];
        snprintf(line, sizeof(line), "pid=0x%llx", (unsigned long long)pid);
        log_line(line);
        if (R_SUCCEEDED(rc)) {
            Service resource = {};
            rc = serviceDispatchIn(&adraw, 1, pid,
                .in_send_pid = true,
                .out_num_objects = 1,
                .out_objects = &resource,
            );
            log_result("adraw root cmd1", rc);
            if (R_SUCCEEDED(rc)) serviceClose(&resource);

            Service applet = {};
            rc = serviceDispatchIn(&adraw, 2, pid,
                .in_send_pid = true,
                .out_num_objects = 1,
                .out_objects = &applet,
            );
            log_result("adraw root cmd2", rc);
            if (R_SUCCEEDED(rc)) serviceClose(&applet);
        }
        serviceClose(&adraw);
    }
    log_line("overlay done");
    smExit();
    return 0;
}
