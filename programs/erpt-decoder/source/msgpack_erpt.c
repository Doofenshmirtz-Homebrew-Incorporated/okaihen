// SPDX-License-Identifier: MIT
#include "msgpack_erpt.h"

#include <inttypes.h>
#include <string.h>

typedef struct {
    const u8* data;
    size_t size;
    size_t pos;
} MpCursor;

static bool mp_read_bytes(MpCursor* c, void* dst, size_t n) {
    if (c->pos + n > c->size) return false;
    memcpy(dst, c->data + c->pos, n);
    c->pos += n;
    return true;
}

static bool mp_read_u8(MpCursor* c, u8* out) { return mp_read_bytes(c, out, 1); }

static bool mp_read_be16(MpCursor* c, u16* out) {
    u8 b[2];
    if (!mp_read_bytes(c, b, 2)) return false;
    *out = (u16)((b[0] << 8) | b[1]);
    return true;
}

static bool mp_read_be32(MpCursor* c, u32* out) {
    u8 b[4];
    if (!mp_read_bytes(c, b, 4)) return false;
    *out = ((u32)b[0] << 24) | ((u32)b[1] << 16) | ((u32)b[2] << 8) | b[3];
    return true;
}

static bool mp_read_be64(MpCursor* c, u64* out) {
    u32 hi = 0, lo = 0;
    if (!mp_read_be32(c, &hi) || !mp_read_be32(c, &lo)) return false;
    *out = ((u64)hi << 32) | lo;
    return true;
}

typedef enum {
    MpVal_Nil, MpVal_Bool, MpVal_Uint, MpVal_Int, MpVal_Str, MpVal_Bin, MpVal_Array, MpVal_Map, MpVal_Other
} MpKind;

typedef struct {
    MpKind kind;
    bool b;
    u64 u;
    s64 s;
    const u8* ptr;
    size_t len;
} MpVal;

static bool mp_next_header(MpCursor* c, MpVal* v) {
    memset(v, 0, sizeof(*v));
    u8 tag = 0;
    if (!mp_read_u8(c, &tag)) return false;

    if (tag <= 0x7f) { v->kind = MpVal_Uint; v->u = tag; return true; }
    if (tag >= 0xe0) { v->kind = MpVal_Int;  v->s = (s8)tag; return true; }
    if ((tag & 0xf0) == 0x80) { v->kind = MpVal_Map;   v->len = tag & 0x0f; return true; }
    if ((tag & 0xf0) == 0x90) { v->kind = MpVal_Array; v->len = tag & 0x0f; return true; }
    if ((tag & 0xe0) == 0xa0) {
        v->kind = MpVal_Str;
        v->len = tag & 0x1f;
        if (c->pos + v->len > c->size) return false;
        v->ptr = c->data + c->pos;
        c->pos += v->len;
        return true;
    }

    switch (tag) {
    case 0xc0: v->kind = MpVal_Nil; return true;
    case 0xc2: v->kind = MpVal_Bool; v->b = false; return true;
    case 0xc3: v->kind = MpVal_Bool; v->b = true;  return true;
    case 0xc4: { u8 n = 0; if (!mp_read_u8(c, &n) || c->pos + n > c->size) return false; v->kind = MpVal_Bin; v->ptr = c->data + c->pos; v->len = n; c->pos += n; return true; }
    case 0xc5: { u16 n = 0; if (!mp_read_be16(c, &n) || c->pos + n > c->size) return false; v->kind = MpVal_Bin; v->ptr = c->data + c->pos; v->len = n; c->pos += n; return true; }
    case 0xc6: { u32 n = 0; if (!mp_read_be32(c, &n) || c->pos + n > c->size) return false; v->kind = MpVal_Bin; v->ptr = c->data + c->pos; v->len = n; c->pos += n; return true; }
    case 0xca: { u32 x = 0; if (!mp_read_be32(c, &x)) return false; v->kind = MpVal_Other; v->u = x; return true; }
    case 0xcb: { u64 x = 0; if (!mp_read_be64(c, &x)) return false; v->kind = MpVal_Other; v->u = x; return true; }
    case 0xcc: { u8 x = 0;  if (!mp_read_u8(c, &x))   return false; v->kind = MpVal_Uint; v->u = x; return true; }
    case 0xcd: { u16 x = 0; if (!mp_read_be16(c, &x)) return false; v->kind = MpVal_Uint; v->u = x; return true; }
    case 0xce: { u32 x = 0; if (!mp_read_be32(c, &x)) return false; v->kind = MpVal_Uint; v->u = x; return true; }
    case 0xcf: { u64 x = 0; if (!mp_read_be64(c, &x)) return false; v->kind = MpVal_Uint; v->u = x; return true; }
    case 0xd0: { u8 x = 0;  if (!mp_read_u8(c, &x))   return false; v->kind = MpVal_Int; v->s = (s8)x; return true; }
    case 0xd1: { u16 x = 0; if (!mp_read_be16(c, &x)) return false; v->kind = MpVal_Int; v->s = (s16)x; return true; }
    case 0xd2: { u32 x = 0; if (!mp_read_be32(c, &x)) return false; v->kind = MpVal_Int; v->s = (s32)x; return true; }
    case 0xd3: { u64 x = 0; if (!mp_read_be64(c, &x)) return false; v->kind = MpVal_Int; v->s = (s64)x; return true; }
    case 0xd9: { u8 n = 0;  if (!mp_read_u8(c, &n) || c->pos + n > c->size) return false; v->kind = MpVal_Str; v->ptr = c->data + c->pos; v->len = n; c->pos += n; return true; }
    case 0xda: { u16 n = 0; if (!mp_read_be16(c, &n) || c->pos + n > c->size) return false; v->kind = MpVal_Str; v->ptr = c->data + c->pos; v->len = n; c->pos += n; return true; }
    case 0xdb: { u32 n = 0; if (!mp_read_be32(c, &n) || c->pos + n > c->size) return false; v->kind = MpVal_Str; v->ptr = c->data + c->pos; v->len = n; c->pos += n; return true; }
    case 0xdc: { u16 n = 0; if (!mp_read_be16(c, &n)) return false; v->kind = MpVal_Array; v->len = n; return true; }
    case 0xdd: { u32 n = 0; if (!mp_read_be32(c, &n)) return false; v->kind = MpVal_Array; v->len = n; return true; }
    case 0xde: { u16 n = 0; if (!mp_read_be16(c, &n)) return false; v->kind = MpVal_Map; v->len = n; return true; }
    case 0xdf: { u32 n = 0; if (!mp_read_be32(c, &n)) return false; v->kind = MpVal_Map; v->len = n; return true; }
    default: return false;
    }
}

static bool mp_skip(MpCursor* c, int depth);

static bool mp_skip_val(MpCursor* c, const MpVal* v, int depth) {
    if (depth > 8) return false;
    if (v->kind == MpVal_Array) {
        for (size_t i = 0; i < v->len; i++)
            if (!mp_skip(c, depth + 1)) return false;
    } else if (v->kind == MpVal_Map) {
        for (size_t i = 0; i < v->len; i++)
            if (!mp_skip(c, depth + 1) || !mp_skip(c, depth + 1)) return false;
    }
    return true;
}

static bool mp_skip(MpCursor* c, int depth) {
    MpVal v;
    return mp_next_header(c, &v) && mp_skip_val(c, &v, depth);
}

static const char* field_name_for_id(u64 id) {
    switch (id) {
    case 10:  return "ErrorCode";
    case 11:  return "ErrorDescription";
    case 12:  return "OccurrenceTimestamp";
    case 115: return "ProgramId";
    case 116: return "AbortFlag";
    case 118: return "FatalFlag";
    case 119: return "OccurrenceTimestampNet";
    case 120: return "ResultBacktrace";
    case 124: return "GeneralRegisterAarch64";
    case 126: return "StackBacktrace64";
    case 128: return "RegisterSetFlag64";
    case 130: return "ProgramMappedAddr64";
    case 131: return "AbortType";
    case 238: return "GpuErrorFaultInfo";
    case 240: return "GpuErrorFaultAddress";
    case 241: return "GpuErrorFaultUnit";
    case 242: return "GpuErrorFaultType";
    case 252: return "ThreadName";
    case 269: return "ModuleClockFrequencies";
    case 425: return "CrashReportHash";
    case 451: return "FileSystemPath";
    case 476: return "SystemAbortFlag";
    case 477: return "ApplicationAbortFlag";
    case 628: return "GpuCrashHash";
    case 695: return "GpuCrashDumpAttachmentId";
    case 751: return "CrashReportFlag";
    default:  return NULL;
    }
}

static void copy_str(char* dst, size_t dst_sz, const u8* src, size_t len) {
    if (len >= dst_sz) len = dst_sz - 1;
    memcpy(dst, src, len);
    dst[len] = '\0';
}

static void handle_field(const char* key_str, bool has_id, u64 id,
                         MpCursor* c, const MpVal* v,
                         FILE* out, ErptCrashSummary* sum) {
    const char* name = key_str ? key_str : field_name_for_id(id);
    if (!name) name = "Field";

    if (out) {
        if (has_id)
            fprintf(out, "  [%" PRIu64 "] %s = ", id, name);
        else
            fprintf(out, "  %s = ", name);
    }

    if (v->kind == MpVal_Str) {
        if (out) fprintf(out, "\"%.*s\"\n", (int)v->len, (const char*)v->ptr);
        if ((has_id && id == 10) || (key_str && strcmp(key_str, "ErrorCode") == 0))
            copy_str(sum->error_code, sizeof(sum->error_code), v->ptr, v->len);
        else if ((has_id && id == 115) || (key_str && strcmp(key_str, "ProgramId") == 0))
            copy_str(sum->program_id, sizeof(sum->program_id), v->ptr, v->len);
        else if ((has_id && id == 252) || (key_str && strcmp(key_str, "ThreadName") == 0))
            copy_str(sum->thread_name, sizeof(sum->thread_name), v->ptr, v->len);
    } else if (v->kind == MpVal_Uint) {
        if (out) fprintf(out, "0x%" PRIx64 " (%" PRIu64 ")\n", v->u, v->u);
        if ((has_id && id == 12) || (key_str && strcmp(key_str, "OccurrenceTimestamp") == 0)) {
            sum->timestamp_user = v->u;
        } else if ((has_id && id == 119) || (key_str && strcmp(key_str, "OccurrenceTimestampNet") == 0)) {
            sum->timestamp_net = v->u;
        } else if ((has_id && id == 130) || (key_str && strcmp(key_str, "ProgramMappedAddr64") == 0)) {
            sum->mapped_base = v->u;
            sum->has_mapped_base = true;
        } else if ((has_id && id == 131) || (key_str && strcmp(key_str, "AbortType") == 0)) {
            sum->abort_type = (u32)v->u;
            sum->has_abort_type = true;
        } else if ((has_id && id == 240) || (key_str && strcmp(key_str, "GpuErrorFaultAddress") == 0)) {
            sum->gpu_fault_addr = v->u;
            sum->has_gpu_fault = true;
        }
    } else if (v->kind == MpVal_Int) {
        if (out) fprintf(out, "%" PRId64 " (0x%" PRIx64 ")\n", v->s, (u64)v->s);
        if (v->s > 0) {
            if ((has_id && id == 12) || (key_str && strcmp(key_str, "OccurrenceTimestamp") == 0))
                sum->timestamp_user = (u64)v->s;
            else if ((has_id && id == 119) || (key_str && strcmp(key_str, "OccurrenceTimestampNet") == 0))
                sum->timestamp_net = (u64)v->s;
        }
    } else if (v->kind == MpVal_Bool) {
        if (out) fprintf(out, "%s\n", v->b ? "true" : "false");
        if ((has_id && id == 116) || (key_str && strcmp(key_str, "AbortFlag") == 0))
            sum->abort_flag = v->b;
        else if ((has_id && id == 751) || (key_str && strcmp(key_str, "CrashReportFlag") == 0))
            sum->crash_flag = v->b;
    } else if (v->kind == MpVal_Bin) {
        if (out) {
            fprintf(out, "<bin %zuB>", v->len);
            const size_t show = v->len < 32 ? v->len : 32;
            for (size_t i = 0; i < show; i++) fprintf(out, " %02x", v->ptr[i]);
            if (v->len > show) fprintf(out, " ...");
            fprintf(out, "\n");
        }
        // Binary u64 arrays for registers/backtrace (if encoded as bin).
        const bool is_regs = (has_id && id == 124) || (key_str && strcmp(key_str, "GeneralRegisterAarch64") == 0);
        const bool is_bt   = (has_id && id == 126) || (key_str && strcmp(key_str, "StackBacktrace64") == 0);
        if (is_regs && v->len >= 8) {
            size_t n = v->len / 8;
            if (n > 38) n = 38;
            memcpy(sum->regs, v->ptr, n * 8);
            sum->reg_count = n;
        } else if (is_bt && v->len >= 8) {
            size_t n = v->len / 8;
            if (n > 32) n = 32;
            memcpy(sum->backtrace, v->ptr, n * 8);
            sum->backtrace_count = n;
        }
    } else if (v->kind == MpVal_Array) {
        const bool is_regs = (has_id && id == 124) || (key_str && strcmp(key_str, "GeneralRegisterAarch64") == 0);
        const bool is_bt   = (has_id && id == 126) || (key_str && strcmp(key_str, "StackBacktrace64") == 0);
        if (out) fprintf(out, "[array len=%zu]", v->len);
        for (size_t i = 0; i < v->len; i++) {
            MpVal elem;
            if (!mp_next_header(c, &elem)) break;
            if (elem.kind == MpVal_Uint || elem.kind == MpVal_Int) {
                const u64 val = (elem.kind == MpVal_Uint) ? elem.u : (u64)elem.s;
                if (is_regs && i < 38) { sum->regs[i] = val; sum->reg_count = i + 1; }
                if (is_bt   && i < 32) { sum->backtrace[i] = val; sum->backtrace_count = i + 1; }
                if (out && i < 16) fprintf(out, " 0x%" PRIx64, val);
            } else {
                mp_skip_val(c, &elem, 1);
            }
        }
        if (out) fprintf(out, "\n");
    } else if (v->kind == MpVal_Map) {
        if (out) fprintf(out, "{map len=%zu}\n", v->len);
        mp_skip_val(c, v, 1);
    } else {
        if (out) fprintf(out, "<kind=%d>\n", v->kind);
    }
}

static bool walk_container(MpCursor* c, FILE* out, ErptCrashSummary* sum, int depth) {
    if (depth > 4) return false;
    MpVal top;
    if (!mp_next_header(c, &top)) return false;

    if (top.kind == MpVal_Array) {
        for (size_t i = 0; i < top.len; i++) {
            if (!walk_container(c, out, sum, depth + 1))
                return false;
        }
        return true;
    }
    if (top.kind == MpVal_Map) {
        for (size_t i = 0; i < top.len; i++) {
            MpVal k, v;
            if (!mp_next_header(c, &k)) return false;
            if (!mp_next_header(c, &v)) return false;
            if (k.kind == MpVal_Str) {
                char kbuf[64];
                copy_str(kbuf, sizeof(kbuf), k.ptr, k.len);
                if (v.kind == MpVal_Map && depth < 3) {
                    if (out) fprintf(out, "[%s]\n", kbuf);
                    // Re-walk nested map entries directly.
                    for (size_t j = 0; j < v.len; j++) {
                        MpVal nk, nv;
                        if (!mp_next_header(c, &nk) || !mp_next_header(c, &nv)) return false;
                        if (nk.kind == MpVal_Uint)
                            handle_field(NULL, true, nk.u, c, &nv, out, sum);
                        else if (nk.kind == MpVal_Str) {
                            char nkbuf[64];
                            copy_str(nkbuf, sizeof(nkbuf), nk.ptr, nk.len);
                            handle_field(nkbuf, false, 0, c, &nv, out, sum);
                        } else {
                            mp_skip_val(c, &nk, depth + 2);
                            mp_skip_val(c, &nv, depth + 2);
                        }
                    }
                } else {
                    handle_field(kbuf, false, 0, c, &v, out, sum);
                }
            } else if (k.kind == MpVal_Uint) {
                handle_field(NULL, true, k.u, c, &v, out, sum);
            } else {
                mp_skip_val(c, &k, depth + 1);
                mp_skip_val(c, &v, depth + 1);
            }
        }
        return true;
    }
    return mp_skip_val(c, &top, depth);
}

static void write_aarch64_regs(FILE* out, const ErptCrashSummary* sum) {
    if (!out || sum->reg_count == 0) return;
    fprintf(out, "\n--- AArch64 Registers (%zu entries) ---\n", sum->reg_count);
    for (size_t i = 0; i < sum->reg_count && i < 31; i += 2) {
        fprintf(out, "  X%02zu = 0x%016" PRIx64, i, sum->regs[i]);
        if (i + 1 < sum->reg_count && i + 1 < 31)
            fprintf(out, "   X%02zu = 0x%016" PRIx64, i + 1, sum->regs[i + 1]);
        fprintf(out, "\n");
    }
    if (sum->reg_count > 31) fprintf(out, "  SP  = 0x%016" PRIx64 "\n", sum->regs[31]);
    if (sum->reg_count > 32) {
        fprintf(out, "  PC  = 0x%016" PRIx64, sum->regs[32]);
        if (sum->has_mapped_base && sum->regs[32] >= sum->mapped_base)
            fprintf(out, "  (base+0x%" PRIx64 ")", sum->regs[32] - sum->mapped_base);
        fprintf(out, "\n");
    }
    if (sum->reg_count > 30 && sum->has_mapped_base && sum->regs[30] >= sum->mapped_base)
        fprintf(out, "  LR  = 0x%016" PRIx64 "  (base+0x%" PRIx64 ")\n",
                sum->regs[30], sum->regs[30] - sum->mapped_base);
    if (sum->reg_count > 33) fprintf(out, "  PST = 0x%016" PRIx64 "\n", sum->regs[33]);
    if (sum->reg_count > 36) fprintf(out, "  ESR = 0x%016" PRIx64 "\n", sum->regs[36]);
    if (sum->reg_count > 37) fprintf(out, "  FAR = 0x%016" PRIx64 "\n", sum->regs[37]);

    if (sum->backtrace_count > 0) {
        fprintf(out, "\n--- Stack Backtrace (%zu frames) ---\n", sum->backtrace_count);
        for (size_t i = 0; i < sum->backtrace_count; i++) {
            fprintf(out, "  #%02zu 0x%016" PRIx64, i, sum->backtrace[i]);
            if (sum->has_mapped_base && sum->backtrace[i] >= sum->mapped_base)
                fprintf(out, "  (base+0x%" PRIx64 ")", sum->backtrace[i] - sum->mapped_base);
            fprintf(out, "\n");
        }
    }
}

bool erptDecodeMsgpackReport(const u8* data, size_t size,
                             FILE* out_file, ErptCrashSummary* summary) {
    memset(summary, 0, sizeof(*summary));
    if (!data || size == 0) return false;
    MpCursor cur = { data, size, 0 };
    bool ok = false;
    // Some ERPT streams concatenate multiple MessagePack objects; decode until EOF.
    while (cur.pos < cur.size) {
        if (!walk_container(&cur, out_file, summary, 0))
            break;
        ok = true;
    }
    write_aarch64_regs(out_file, summary);
    return ok;
}
