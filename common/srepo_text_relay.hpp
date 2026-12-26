// SPDX-License-Identifier: GPL-2.0-only
// Header-only text-report relay for KAC-donor NSOs that have srepo:u in their
// SAC but cannot touch NAND and do not have erpt:c (e.g. tsec.autogen). It
// reuses the live srepo:u cmd 13005 logger shared-memory pool and the KHNK1 /
// KHNC2 framing already decoded by the gpu-cmpt-probe NRO
// (write_text_report_from_pool + find_relay_control in probe_nvkernel.c), so a
// donor using this relay needs no NRO-side changes beyond a launcher.
//
// This is the text subset of nvkernel-probe's richer relay (which also streams
// KHNB2 binary carveout chunks). A donor that only emits a text report should
// use this; nvkernel-probe keeps its own binary-capable relay.
#pragma once

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <switch.h>
#include <switch/arm/counter.h>

#include "nvkernel_dump_protocol.h"

class SrepoTextRelay {
public:
    static constexpr size_t MaxSlots = 15;
    static constexpr size_t HeaderReserve = NVKERNEL_RELAY_HEADER_RESERVE;
    static constexpr size_t ChunkMetaMax = NVKERNEL_RELAY_CHUNK_META_MAX;

    // Opens the srepo:u logger pool and reserves the last slot for the KHNC2
    // control block. Returns false (and leaves the relay inactive) on any
    // failure; callers then simply skip relaying.
    bool open(uint32_t run_tag) {
        tag_ = run_tag & 0xffffu;
        if (R_FAILED(smGetService(&srepo_, "srepo:u")))
            return false;

        const u32 selector = 1;
        struct {
            u32 pool_size;
            u32 block_offset;
            u32 block_size;
        } info = {};

        Result rc = serviceDispatchInOut(&srepo_, 13005, selector, info,
            .out_num_objects = 1,
            .out_objects = &logger_,
            .out_handle_attrs = { SfOutHandleAttr_HipcCopy },
            .out_handles = &sh_h_);
        if (R_FAILED(rc) || sh_h_ == INVALID_HANDLE || info.pool_size < 0x400 ||
            info.block_size < 0x100) {
            close();
            return false;
        }

        pool_size_ = info.pool_size;
        shmemLoadRemote(&sh_, sh_h_, pool_size_, Perm_Rw);
        if (R_FAILED(shmemMap(&sh_))) {
            close();
            return false;
        }
        base_ = static_cast<u8*>(shmemGetAddr(&sh_));

        slot_off_[0] = info.block_offset;
        slot_sz_[0] = info.block_size;
        num_slots_ = 1;
        for (size_t i = 1; i < MaxSlots; i++) {
            struct { u32 off; u32 sz; } next_blk = {};
            if (R_FAILED(serviceDispatchOut(&logger_, 0, next_blk)))
                break;
            if (next_blk.off + next_blk.sz > pool_size_ || next_blk.sz < 0x100)
                break;
            slot_off_[num_slots_] = next_blk.off;
            slot_sz_[num_slots_] = next_blk.sz;
            num_slots_++;
        }

        active_ = (base_ != nullptr && num_slots_ > 0);
        initControl();
        return active_;
    }

    bool active() const { return active_; }
    size_t numSlots() const { return num_slots_; }

    // Writes the current report buffer across the data slots as KHNK1 chunks.
    void flush(const char* report, size_t pos) {
        if (!active_ || pos == 0 || !report)
            return;
        const size_t slots = dataSlots();
        if (!slots)
            return;
        const size_t max_payload = (slot_sz_[0] > HeaderReserve + ChunkMetaMax + 1)
                                       ? (slot_sz_[0] - HeaderReserve - ChunkMetaMax - 1)
                                       : 0;
        if (max_payload == 0)
            return;

        size_t total_chunks = (pos + max_payload - 1) / max_payload;
        if (total_chunks == 0)
            total_chunks = 1;
        if (total_chunks > slots)
            total_chunks = slots;

        for (size_t idx = 0; idx < total_chunks; idx++) {
            const u32 cur_off = slot_off_[idx];
            const u32 cur_sz = slot_sz_[idx];
            if (cur_off + cur_sz > pool_size_ || cur_sz <= HeaderReserve + ChunkMetaMax + 1)
                break;
            const size_t src_off = idx * max_payload;
            const size_t rem = (src_off < pos) ? (pos - src_off) : 0;
            const size_t take = rem > max_payload ? max_payload : rem;
            char* dst = reinterpret_cast<char*>(base_ + cur_off + HeaderReserve);
            const int hlen = std::snprintf(dst, ChunkMetaMax, "KHNK1:%04x:%zu/%zu:%zu\n",
                                           tag_, idx, total_chunks, take);
            if (hlen > 0 && static_cast<size_t>(hlen) + take < cur_sz - HeaderReserve) {
                std::memcpy(dst + hlen, report + src_off, take);
                dst[hlen + take] = '\0';
            }
        }
        __sync_synchronize();
    }

    // Signals the NRO that the text report is complete and waits for its ack.
    bool signalTextReady() {
        NvKernelRelayControl* c = control();
        if (!c)
            return false;
        c->seq = 0;
        c->chunk_offset = 0;
        c->chunk_length = 0;
        c->total_size = 0;
        c->sent = 0;
        c->error = 0;
        __sync_synchronize();
        c->phase = NvKernelRelayPhase_TextReady;
        __sync_synchronize();
        return waitForAck(1, 0xE001u);
    }

    // Asks the NRO to save the report before the donor does something that may
    // crash the console. Sequence numbers must rise. Returns false when the
    // report was not confirmed saved. Do not mix with signalTextReady().
    bool checkpoint(const char* report, size_t pos, uint32_t seq) {
        NvKernelRelayControl* c = control();
        if (!c)
            return false;
        flush(report, pos);
        c->seq = seq;
        __sync_synchronize();
        return waitForAck(seq, 0xE001u);
    }

    void finishDone() {
        NvKernelRelayControl* c = control();
        if (c) {
            c->phase = NvKernelRelayPhase_Done;
            __sync_synchronize();
        }
    }

    void finishError(uint32_t error) {
        NvKernelRelayControl* c = control();
        if (c) {
            c->error = error;
            __sync_synchronize();
            c->phase = NvKernelRelayPhase_Error;
            __sync_synchronize();
        }
    }

    void close() {
        if (base_) {
            shmemUnmap(&sh_);
            base_ = nullptr;
        }
        if (sh_h_ != INVALID_HANDLE) {
            svcCloseHandle(sh_h_);
            sh_h_ = INVALID_HANDLE;
        }
        serviceClose(&logger_);
        serviceClose(&srepo_);
        active_ = false;
    }

    NvKernelRelayControl* control() {
        if (!active_ || num_slots_ < 2)
            return nullptr;
        const size_t last = num_slots_ - 1;
        if (slot_sz_[last] < HeaderReserve + sizeof(NvKernelRelayControl))
            return nullptr;
        return reinterpret_cast<NvKernelRelayControl*>(base_ + slot_off_[last] + HeaderReserve);
    }

private:
    size_t dataSlots() const {
        return (active_ && num_slots_ > 1) ? num_slots_ - 1 : (active_ ? num_slots_ : 0);
    }

    void initControl() {
        NvKernelRelayControl* c = control();
        if (!c)
            return;
        std::memset(c, 0, sizeof(*c));
        std::memcpy(c->magic, NVKERNEL_RELAY_CTL_MAGIC, NVKERNEL_RELAY_CTL_MAGIC_LEN);
        c->tag = tag_;
        c->phase = NvKernelRelayPhase_Init;
        __sync_synchronize();
    }

    bool waitForAck(uint32_t expected, uint32_t timeout_error) {
        NvKernelRelayControl* c = control();
        if (!c)
            return false;
        const u64 deadline = armGetSystemTick() + armNsToTicks(15000000000ULL);
        while (c->ack < expected) {
            if (armGetSystemTick() >= deadline) {
                c->error = timeout_error;
                __sync_synchronize();
                c->phase = NvKernelRelayPhase_Error;
                __sync_synchronize();
                return false;
            }
            svcSleepThread(1000000ULL);
        }
        return true;
    }

    Service srepo_ = {};
    Service logger_ = {};
    Handle sh_h_ = INVALID_HANDLE;
    SharedMemory sh_ = {};
    u8* base_ = nullptr;
    u32 pool_size_ = 0;
    u32 slot_off_[MaxSlots] = {};
    u32 slot_sz_[MaxSlots] = {};
    size_t num_slots_ = 0;
    u32 tag_ = 0;
    bool active_ = false;
};
