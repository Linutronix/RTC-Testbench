.. SPDX-License-Identifier: BSD-2-Clause
..
.. Copyright (C) 2024 Linutronix GmbH
.. Author Kurt Kanzenbach <kurt@linutronix.de>
..
.. Testbench documentation Wireshark guide.
..

.. _Wireshark:

Wireshark
=========

Wireshark Dissector
^^^^^^^^^^^^^^^^^^^

The Linux RealTime Communication Testbench frame format is different from regular PROFINET
frames. It carries its own MetaData which is used for gathering statistics and catching
errors. Therefore, the default PROFINET dissector in Wireshark indicates erroneous data. To show
more useful data use the dissector provided in ``scripts/testbench.lua``.

Copy this file to the Wireshark plugin folder. The plugin folder can be determined by going to help
-> About Wireshark -> Folders. Afterwards restart Wireshark. It should look like this:

.. image:: images/wireshark_dissector.png
  :width: 600
  :alt: Wireshark dissector example

MetaData
^^^^^^^^

All frames except EtherCAT carry the following MetaData in network byte order. In PROFINET frames
it follows the FrameId, in secured PROFINET frames the security header. In all other frames it is
at the start of the payload.

.. list-table:: Testbench MetaData
   :widths: 20 15 65
   :header-rows: 1

   * - Field
     - Size
     - Description

   * - FrameCounter
     - 4 bytes
     - Bits 0-15: Frame number within the cycle, or within the burst period for the burst
       traffic classes. Bits 16-31: Bits 32-47 of the cycle counter.

   * - CycleCounter
     - 4 bytes
     - Bits 0-31 of the cycle counter.

   * - TxTimestamp
     - 8 bytes
     - Transmit timestamp in nanoseconds.

The cycle counter is 48 bits wide. For the first 2^32 cycles, the upper bits are zero, and
FrameCounter is simply the frame number within the cycle. The dissector shows the full cycle
counter as ``Testbench.Cycle``. It only handles PROFINET frames (EtherType ``0x8892``).

For the burst traffic classes (Rta, Dcp, Lldp, UdpHigh and UdpLow), the cycle counter counts burst
periods (``<Class>BurstPeriodNS``) instead of application cycles.
