# Installation

## Requirements

- Python **3.9+**
- **libpcap** (runtime library and headers for building/development)

```sh
# Debian / Ubuntu
sudo apt install libpcap0.8          # runtime
sudo apt install libpcap-dev         # development/CI

# Fedora / RHEL
sudo dnf install libpcap libpcap-devel

# macOS: libpcap ships with the OS
```

The tool itself is pure Python and uses `ctypes`; there are no third-party
runtime dependencies.

## From PyPI

```sh
python3 -m pip install pyptpchecker
pyptpchecker --version
```

## From a checkout

```sh
git clone https://github.com/verbreda/pyptpchecker.git
cd pyptpchecker
python3 -m pip install .
# development install with test/lint/type tools:
python3 -m pip install -e ".[dev]"
```

Run without installing:

```sh
python3 -m pyptpchecker --help
```

## Capture permissions

Reading savefiles needs no privileges. Live capture needs raw packet access:

```sh
sudo pyptpchecker -i eth0
# or grant the interpreter the minimum capabilities:
sudo setcap cap_net_raw,cap_net_admin=eip "$(command -v python3)"
pyptpchecker -i eth0
```

The tool installs a PTP-only BPF filter for live capture so unrelated traffic
is dropped in the kernel. If the filter cannot be installed, it warns and
captures everything (still filtering in user space).

## Verifying the install

```sh
python3 -m unittest discover -s tests -t .   # from a checkout
pyptpchecker -r samples/gptp-sample.pcap --strict
```
