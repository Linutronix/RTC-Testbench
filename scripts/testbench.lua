--
-- Copyright (C) 2024 Linutronix GmbH
-- Author Kurt Kanzenbach <kurt@linutronix.de>
--
-- SPDX-License-Identifier: BSD-2-Clause
--
testbench_proto = Proto("Testbench", "Linux RealTime Communication Testbench Protocol")

-- MetaData valid for all frames
frame_id = ProtoField.uint16("Testbench.FrameId", "frame_id", base.HEX)
-- The frame counter carries the frame number within the cycle in its lower 16 bits and bits 32-47
-- of the 48 bit cycle counter in its upper 16 bits.
frame_counter = ProtoField.uint32("Testbench.FrameCounter", "frame_counter", base.DEC, nil, 0x0000ffff)
local cycle_counter_high = ProtoField.uint32("Testbench.CycleCounterHigh", "cycle_counter_high", base.DEC, nil, 0xffff0000)
cycle_counter = ProtoField.uint32("Testbench.CycleCounter", "cycle_counter", base.DEC)
local cycle = ProtoField.uint64("Testbench.Cycle", "cycle", base.DEC)
tx_timestamp = ProtoField.uint64("Testbench.TxTimestamp", "tx_timestamp", base.DEC)

-- SecurityMetaData only valid for secured frames
sec_info = ProtoField.uint8("Testbench.SecInfo", "sec_info", base.HEX)
sec_control = ProtoField.uint8("Testbench.SecControl", "sec_control", base.HEX)
sec_sequence_counter = ProtoField.uint32("Testbench.SecSequenceCounter", "sec_sequence_counter", base.DEC)
sec_length = ProtoField.uint16("Testbench.SecLength", "sec_length", base.DEC)
sec_checksum = ProtoField.bytes("Testbench.SecChecksum", "sec_checksum")

testbench_proto.fields = { frame_id, frame_counter, cycle_counter_high, cycle_counter, cycle,
			   tx_timestamp, sec_info, sec_control, sec_sequence_counter, sec_length,
			   sec_checksum }

function testbench_proto.dissector(buffer, pinfo, tree)
   local length = buffer:len()
   -- At least the FrameId is required
   if length < 2 then return end

   pinfo.cols.protocol = testbench_proto.name

   local id = buffer(0, 2):uint()
   local meta_offset

   local sec = false
   local traffic_class = "Unknown"
   if id == 0x0100 then traffic_class = "TSN High" end
   if id == 0x0200 then traffic_class = "TSN Low" end
   if id == 0x8000 then traffic_class = "RTC" end
   if id == 0xfc01 then traffic_class = "RTA" end
   if id == 0xfefe then traffic_class = "DCP" end

   if id == 0x0101 then
      traffic_class = "TSN High Sec"
      sec = true
   end

   if id == 0x0201 then
      traffic_class = "TSN Low Sec"
      sec = true
   end

   if id == 0x8001 then
      traffic_class = "RTC Sec"
      sec = true
   end

   if id == 0xfc02 then
      traffic_class = "RTA Sec"
      sec = true
   end

   -- MetaData follows the FrameId, or the security header for secured frames
   local min_length
   if sec then
      meta_offset = 10
      min_length = meta_offset + 16 + 16
   else
      meta_offset = 2
      min_length = meta_offset + 16
   end

   local subtree = tree:add(testbench_proto, buffer(), "Testbench MetaData")
   subtree:add(frame_id, buffer(0, 2))

   -- Other PROFINET frames, e.g., from real devices, may be shorter
   if length < min_length then
      pinfo.cols.info = traffic_class .. " | Too short for MetaData"
      subtree:append_text(" (too short)")
      return
   end

   local frame = buffer(meta_offset + 2, 2):uint()
   local cycle_value = UInt64.new(buffer(meta_offset + 4, 4):uint(), buffer(meta_offset, 2):uint())

   pinfo.cols.info = traffic_class .. " | Frame: " .. frame .. " Cycle: " .. tostring(cycle_value)

   if sec then
      subtree:add(sec_info, buffer(2, 1))
      subtree:add(sec_control, buffer(3, 1))
      subtree:add(sec_sequence_counter, buffer(4, 4))
      subtree:add(sec_length, buffer(8, 2))
   end
   subtree:add(frame_counter, buffer(meta_offset, 4))
   subtree:add(cycle_counter_high, buffer(meta_offset, 4))
   subtree:add(cycle_counter, buffer(meta_offset + 4, 4))
   subtree:add(cycle, cycle_value):set_generated()
   subtree:add(tx_timestamp, buffer(meta_offset + 8, 8))
   if sec then
      subtree:add(sec_checksum, buffer(length - 16, 16))
   end
end

local ether_table = DissectorTable.get("ethertype")
ether_table:add(0x8892, testbench_proto)
