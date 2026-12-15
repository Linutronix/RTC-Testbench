.. SPDX-License-Identifier: BSD-2-Clause
..
.. Copyright (C) 2026 Intel Corporation
.. Author Hector Blanco Alcaine <hector.blanco.alcaine@intel.com>
..
.. Testbench documentation agentic coding file.
..

Agentic Coding
==============

The repository supports working on the Linux RealTime Communication ``Testbench`` together with
AI coding agents. The support is optional, independent of any particular agent product, and not
needed to build, run or contribute to the ``Testbench`` in the usual way. It consists of:

- ``AGENTS.md`` in the repository root: guidance for agents on the code base, the build, the unit
  tests, the coding style and the documentation.
- The ``agent-rtctb`` skill in ``.agents/skills/agent-rtctb/``: a ``SKILL.md`` following the common
  ``.agents/skills/<name>/SKILL.md`` layout plus helper scripts. It lets an agent (or a human) work
  on a pair of remote target machines: synchronize the current worktree, build it there, collect
  real-time diagnostics, reset test NICs safely and run ``reference`` and ``mirror`` against each
  other.

Local work such as reading code, editing, building and running the unit tests needs nothing but
``AGENTS.md``. The skill is for running test scenarios on target hardware.

Security considerations
-----------------------

.. warning::

   ``agent-rtctb setup-dut`` gives the agent account **unrestricted passwordless root** on the
   target machine (``NOPASSWD: ALL``, see ``assets/dut/sudoers.agent-rtctb.in``). It is not a list
   of allowed commands and cannot sensibly be one: ``exec`` and ``run-pair`` run arbitrary commands
   as root with real-time priorities, raw sockets and XDP, so any list that permitted them would
   be root-equivalent as well.

   The real risk is therefore not limited to the commands an agent types. It is **the software it
   deploys**: ``sync`` copies the worktree to the target, ``build`` compiles it there, and
   ``exec`` and ``run-pair`` run the result as root. Anything in the worktree executes as root on
   the target, be it code written by the agent, code from a branch or patch, or behaviour steered
   by untrusted text the agent has read.

   The NIC guard described below protects against mistakes, such as cutting off the management
   link of a target. It is not a security boundary, because the real binaries can still be called
   by absolute path.

   Use dedicated lab machines that can be reinstalled at any time. Keep them on an isolated
   network without access to production systems, and do not keep credentials or other secrets on
   them. Review what an agent is about to run, and never let it provision a target on its own:
   ``setup-dut`` needs administrator credentials that only you should provide.

Security can be improved further in the future, for example by running the ``Testbench`` itself
with a reduced set of capabilities instead of full root, or by relying on small privileged helpers
for the few operations that need them, such as NIC reset and qdisc setup, instead of general
``sudo``.

Prerequisites
-------------

The workstation (where the agent runs) needs ``bash``, ``git``, ``ssh``, ``rsync`` and ``tar``,
plus ``zstd`` if the targets compress their diagnostics with it. Each target needs a Debian or
Ubuntu based system with a PREEMPT_RT kernel, Python 3.10 or newer, ``sudo`` and ``systemd``. The
following packages are available on Debian 13 and Ubuntu 26.04:

.. code-block:: bash
   :caption: Required packages on each target

   sudo apt update
   sudo apt install -y rsync sudo openssh-server python3 iproute2 ethtool kmod util-linux \
      systemd build-essential cmake pkg-config clang llvm libbpf-dev libyaml-dev \
      libxdp-dev libssl-dev linuxptp libcmocka-dev

See :doc:`build` for the complete list of build dependencies, including the optional ones. The
diagnostics collected by ``sysinfo`` use further tools. They are optional, and missing ones are
listed in ``00-MISSING-TOOLS.txt`` of the result:

.. code-block:: bash
   :caption: Optional packages for ``sysinfo`` (Debian 13)

   sudo apt install -y numactl hwloc dmidecode pciutils usbutils lsof bpftool adjtimex zstd \
      procps linux-cpupower
   sudo apt install -y cpuid    # x86 only

.. code-block:: bash
   :caption: Optional packages for ``sysinfo`` (Ubuntu 26.04)

   sudo apt install -y numactl hwloc dmidecode pciutils usbutils lsof bpftool adjtimex zstd \
      procps linux-tools-common linux-tools-$(uname -r)
   sudo apt install -y cpuid    # x86 only

Workstation setup
-----------------

The helper scripts are plain bash and need no installation. ``init`` creates the configuration
file from an example (an existing one is never overwritten) and the results directory, and can
link the command into a directory on your ``PATH``:

.. code-block:: bash
   :caption: Create the configuration and link the command

   .agents/skills/agent-rtctb/scripts/agent-rtctb init --link-bin ~/.local/bin

Then list your targets in ``~/.config/agent-rtctb/config.env``. The file is read by bash, so use
``$HOME`` rather than ``~`` inside quoted values. Only ``AGENT_RTCTB_HOSTS`` has to be set, all
other variables are optional:

.. list-table::
   :header-rows: 1
   :widths: 28 24 48

   * - Variable
     - Default
     - Meaning
   * - ``AGENT_RTCTB_HOSTS``
     - empty (no target can be used)
     - Space separated SSH aliases of the targets. Only these can be used.
   * - ``AGENT_RTCTB_USER``
     - ``agent-rtctb``
     - Account on the targets. The tools always connect as this user (``ssh -l``), whatever your
       SSH configuration says for the alias.
   * - ``AGENT_RTCTB_SLICE``
     - empty (systemd default)
     - Default systemd slice for ``exec`` and ``run-pair``, overridden by ``--slice``.
   * - ``AGENT_RTCTB_NOTES``
     - empty
     - Free text shown by ``list-hosts``, for example the cabling between the targets.
   * - ``AGENT_RTCTB_RESULTS``
     - ``${XDG_CACHE_HOME:-$HOME/.cache}/agent-rtctb/results``
     - Where results are stored on the workstation, see below.
   * - ``AGENT_RTCTB_REMOTE_WORKTREES``
     - ``/home/<AGENT_RTCTB_USER>/worktrees``
     - Directory for synchronized worktrees on the targets.
   * - ``AGENT_RTCTB_SYSINFO_COLLECTOR``
     - ``collect-sysinfo.sh`` next to the command
     - Script that ``sysinfo`` copies to the targets and runs there.

The location of the file itself is ``${XDG_CONFIG_HOME:-$HOME/.config}/agent-rtctb/config.env``. It
can be changed with the ``AGENT_RTCTB_CONFIG`` environment variable, which is not a setting of the
file. A missing file is not an error, but then no target is configured.

The SSH aliases come from your ``~/.ssh/config``, which also selects the address and the key.
``assets/ssh_config.example`` is a starting point. It uses a dedicated key, which you can generate
with:

.. code-block:: bash

   ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519_agent-rtctb

Results
~~~~~~~

Results are never written into the repository. ``sysinfo`` dumps and ``run-pair`` logs go to
``${XDG_CACHE_HOME:-~/.cache}/agent-rtctb/results/<worktree>/``, or below ``AGENT_RTCTB_RESULTS``
if set. ``agent-rtctb results-dir`` prints (and creates) the directory for the current worktree.

The agent must be allowed to read this directory. How to grant that depends on the agent; for
example Claude Code accepts additional directories with ``--add-dir`` or the
``permissions.additionalDirectories`` setting. Result files contain host names, MAC addresses,
serial numbers and process arguments of the targets. Keep them out of commits, issues and pull
requests.

Making the skill visible to an agent
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Agents that implement the common ``.agents/skills/`` layout find the skill in the repository by
themselves. Agents that look elsewhere need a link to the skill directory, preferably in your user
configuration so that nothing is added to the repository and every worktree works. ``init`` creates
it and refuses to replace anything that is not a symbolic link. For Claude Code, whose user skills
live in ``~/.claude/skills``:

.. code-block:: bash

   .agents/skills/agent-rtctb/scripts/agent-rtctb init --link-skill ~/.claude/skills

Target provisioning
-------------------

``setup-dut`` prepares one or more targets over SSH. It takes a login with ``root`` or ``sudo``
rights; a password prompt for ``sudo`` is supported when run from a terminal. The command is
idempotent:

.. code-block:: bash
   :caption: Provision two targets and verify the agent login

   agent-rtctb setup-dut --verify-alias sut-a admin@192.0.2.10 admin@192.0.2.11

It installs:

- The unprivileged account (``agent-rtctb`` by default) with your public key
  (``~/.ssh/id_ed25519_agent-rtctb.pub`` by default, see ``--pubkey``).
- ``/etc/security/limits.d/90-<user>.conf`` allowing ``SCHED_FIFO`` up to ``--rtprio`` (98 by
  default) and unlimited locked memory, as needed for AF_XDP.
- The NIC guard in ``/usr/local/libexec/agent-rtctb-guard/``.
- ``/etc/sudoers.d/<user>``, validated with ``visudo`` before it is activated. Read the security
  considerations above first.

NIC guard
~~~~~~~~~

The guard consists of ``nic-guard.py`` and links named ``ip``, ``tc``, ``ethtool``, ``devlink``,
``modprobe`` and ``agent-rtctb-reset-nic``. Its directory comes first in the ``sudo`` search path,
so unqualified calls to these tools pass through it. It refuses to change, reset or unload:

- Loopback and the interface that carries the default route.
- USB attached Ethernet interfaces.
- The onboard management NIC of common x86 boards, recognised by the ``e1000e`` driver or by the
  Intel LAN controller at PCI slot ``00:1f.6``. This is a heuristic with a default for the common
  case. It is defined by ``PROTECTED_DRIVERS``, ``LOM_VENDOR_ID`` and ``LOM_SLOT_SUFFIX`` in
  ``nic-guard.py``.
- PCI devices that are not network controllers.

Workflow
--------

Commands that take host names accept only those listed in ``AGENT_RTCTB_HOSTS``. Run them from
within the worktree. ``<results>`` below stands for the output of ``agent-rtctb results-dir``.

.. code-block:: bash
   :caption: Typical session

   agent-rtctb list-hosts
   agent-rtctb sysinfo sut-a sut-b
   agent-rtctb sync sut-a sut-b
   agent-rtctb build sut-a sut-b
   agent-rtctb run-pair --ref-host sut-a --mirror-host sut-b --timeout 120 \
      --mirror "cd tests/profinet && ./flow.sh enp3s0 && cp ../../build/xdp_kern_*.o . && mirror -c mirror.yaml" \
      --ref "cd tests/profinet && ./flow.sh enp3s0 && cp ../../build/xdp_kern_*.o . && reference -c reference.yaml"

``list-hosts``
   Shows the configured targets and notes. An agent is expected to run it first and to ask which
   two targets, test NICs and scenario to use unless told, because any target can act as
   ``reference`` or ``mirror`` depending on the cabling.

``sysinfo``
   Collects hardware, CPU frequency and C-state, kernel, IRQ affinity, cgroup, network, TSN, PTP
   and tracing information and stores it in ``<results>/sysinfo-<timestamp>/<host>/``. Start
   with ``extracted/00-SUMMARY.txt`` and ``extracted/00-MISSING-TOOLS.txt``, then look at the
   individual files. Files with the suffixes ``.t0`` and ``.t1_after_1s`` hold two samples taken
   one second apart.

``sync``
   Copies the current worktree to ``<remote-worktrees>/<worktree>/RTC-Testbench/`` on the
   targets, without ``.git``, ``.claude``, ``.agents`` and build directories.

``build``
   Configures and builds there, in ``build/`` next to ``src/``, so that ``../../build/*`` used by
   the scenarios in ``tests/`` resolves. Unit tests are built and run if ``cmocka`` is installed.
   Further arguments after ``--`` go to ``cmake``.

``exec``
   Runs a command on one or more targets in the synchronized worktree, as root, below
   ``systemd-run``. ``build/`` is first in ``PATH`` and ``BUILD_DIR`` is set. The worktree
   directory is created by ``sync``, so run that first. The command is passed as a single string
   to a shell, so quote it as one unit. ``--timeout`` (180 seconds by default) bounds the run and
   ``--slice`` selects the systemd slice.

``run-pair``
   Starts ``--mirror`` on one target, waits briefly, runs ``--ref`` on the other and then fetches
   both logs to ``<results>/<run-id>/ref-<host>/`` and ``mirror-<host>/``. The commands see
   ``RUN_DIR`` as a place for additional output that is fetched as well. Like all scenarios, the
   ``mirror`` is started first. Each command runs in a transient systemd unit that ends with the
   command, so the application has to stay in the foreground. The ``mirror.sh`` and ``ref.sh``
   wrappers in ``tests/``, which start it in the background and exit, cannot be used as they are.
   Their steps can be given directly, as in the example above. The statistics of the ``Testbench``
   itself go to the file set by ``LogFile`` in its YAML configuration, ``/var/log/...`` in the
   scenarios under ``tests/``. ``run-pair`` does not fetch that path, so read it afterwards with
   ``exec``, for example ``agent-rtctb exec sut-a -- cat /var/log/reference_vid100.log``.

   Three details matter when running a scenario this way:

   * The threads are pinned to the CPUs in the YAML files. Where CPUs are isolated, the default
     ``system.slice`` usually excludes them and thread creation fails with ``Invalid argument``.
     Select a slice that allows them with ``--slice``. ``systemctl show -p AllowedCPUs <slice>``
     lists what a slice allows, and that includes the CPU of the ``Log`` thread.
   * Unless ``ApplicationBaseStartTimeNS`` is set, the threads start 30 seconds after the program.
     Use ``0`` to start at once, which is fine without PTP, or make sure the commands run longer.
   * The applications run until they are stopped. Bound them with ``timeout -s INT <seconds>``,
     for example ``--ref "timeout -s INT 15 reference -c reference.yaml"``. The exit status of
     the command, 124 in this case, becomes the exit status of ``agent-rtctb``. The one-way
     figures are only meaningful with synchronized clocks (PTP).

``--lock <key>``
   ``exec`` takes a non-blocking lock named after the key on the target if ``--lock`` is given,
   and ``reset-nic`` always does (its key is the NIC unless changed, ``--no-lock`` disables it).
   The lock keeps two runs from using the same NIC at once: the second one fails at once instead
   of waiting, prints which lock is held and exits with status 75. Use the NIC name or PCI
   address as key. For ``run-pair`` the key only becomes part of the run directory name.

``reset-nic``
   Brings a test NIC back to a clean state. Always use it instead of calling ``modprobe -r`` or
   writing to ``/sys/bus/pci``. The default mode is the least invasive one:

   .. list-table::
      :header-rows: 1
      :widths: 15 85

      * - Mode
        - Action
      * - ``soft``
        - Detach XDP, delete VLANs, ``taprio`` and ``etf`` qdiscs, bounce the link and wait for
          carrier.
      * - ``adapter``
        - ``soft`` plus ``ethtool --reset <iface> all``. The command fails with a hint if the
          driver does not support it, which is the case for ``igc``.
      * - ``driver``
        - Unbind and bind the single port. Safe if sibling ports on the same driver are busy.
      * - ``module``
        - Unload and load the kernel module. Resets all ports bound to that driver on the target,
          so avoid it while a sibling port is in use.
      * - ``pci``
        - PCIe function level reset plus driver rebind, for hung NIC firmware or DMA.

   The ``driver``, ``module`` and ``pci`` modes probe the driver again, which also discards
   settings made with ``ethtool`` (for example a restricted set of advertised link modes) and
   queue configuration. Apply them again afterwards, as the ``flow.sh`` scripts of the scenarios do.

Contributing to the skill
-------------------------

.. code-block:: text

   AGENTS.md                                  Guidance for agents
   .agents/skills/agent-rtctb/
       SKILL.md                               What an agent reads
       scripts/agent-rtctb                    Command line interface
       scripts/agent-rtctb-setup-dut          Target provisioning over SSH
       scripts/collect-sysinfo.sh             Diagnostics, runs as root on the target
       assets/dut/                            Files installed on the targets
       assets/*.example                       Configuration examples

When changing a subcommand or an option, update ``SKILL.md``, this page and ``AGENTS.md`` if
needed. The shell scripts are checked with ``shellcheck`` and formatted with ``shfmt -i 2 -s``,
the Python guard with ``black``, ``isort`` and ``flake8``, and every file needs license
information, see :doc:`qa`. These checks also run as pre-commit hooks.

Keep tracked files free of anything specific to a lab or a person: use the ``sut-a`` and ``sut-b``
placeholders and addresses from the documentation ranges (``192.0.2.0/24``), and never add host
names, accounts, keys or result data.
