## Benchmark

### Memory on Linux

DPIBreak 0.6.2 (release tarball, static musl), started with
`sudo dpibreak`, with no options.

Environment: Gentoo Linux, kernel 7.3.7, sudo 1.9.17p2, AMD Ryzen 7
PRO 8840U.

`sudo` forks once more to monitor the command, so there are three
processes:

| Process          | VmRSS   | RssAnon | RssFile | VmSize   |
|------------------|---------|---------|---------|----------|
| `sudo` (outer)   | 5588 kB | 964 kB  | 4624 kB | 16156 kB |
| `sudo` (monitor) | 2212 kB | 964 kB  | 1248 kB | 16156 kB |
| `dpibreak`       | 688 kB  | 88 kB   | 600 kB  | 964 kB   |

`RssAnon` is the heap and stack; `RssFile` is mostly the mapped
binary itself (and shared libraries, for `sudo`).

The numbers are taken after opening HTTPS connections to the 1000
domains in [scripts/urls.txt](../scripts/urls.txt), 32 at a time (635
of them answered; the rest timed out or failed to resolve). They
are the same as right after startup; `VmHWM` (peak RSS) stayed at
688 kB. Handling all of them took 0.11 s of CPU time (`utime` +
`stime`).

To reproduce, stop any running dpibreak and run
[scripts/bench-mem.sh](../scripts/bench-mem.sh). It starts
`sudo dpibreak` (set `DPIBREAK` to use another binary), opens the
connections and prints the numbers above.
