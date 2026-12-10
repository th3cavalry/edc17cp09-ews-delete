// Sweeps TriCore code region for calibration references in user's int_flash.bin
// @category EDC17CP09
// @author Hermes (Java version)

import ghidra.program.model.listing.*;
import ghidra.program.model.address.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.scalar.*;
import ghidra.program.model.symbol.*;
import ghidra.program.model.pcode.*;
import ghidra.util.task.TaskMonitor;

import java.io.*;
import java.util.*;

public class SweepCalibPointers_UserBin extends ghidra.app.script.GhidraScript {

    // User's binary memory layout (from medc17_checksum_tool.py output):
    // Internal Flash regions:
    // - Dataset #1:           file 0x00000000-0x00003FFF, mem 0x80000000-0x80003FFF
    // - Customer Block:       file 0x00004000-0x0000E803, mem 0x80004000-0x8000E803
    // - Tuning Protection:    file 0x00014000-0x00017EFF, mem 0x80014000-0x80017EFF
    // - Startup Block:        file 0x00018000-0x0001FEFF, mem 0x80018000-0x8001FEFF
    // - App Software #0:      file 0x00020000-0x0017FF03, mem 0x80020000-0x8017FF03

    // But raw binary import puts file at 0x00000000, so we need to check at file offsets
    // App Software #0 file offset: 0x20000-0x17FF03
    // Memory address = file offset + 0x80000000

    static final long FILE_APP_START = 0x20000;
    static final long FILE_APP_END = 0x180000;
    static final long MEM_APP_START = 0x80020000;
    static final long MEM_APP_END = 0x80180000;

    // Calibration memory regions to check references against
    static final long CALIB_MEM_LO = 0x80000000;
    static final long CALIB_MEM_HI = 0x80200000;

    // Load known map addresses from scan_mpc.json if available
    Set<Long> knownAddresses = new HashSet<>();

    public void run() throws Exception {
        loadKnownAddresses();

        println("Known addresses from scan_mpc.json: " + knownAddresses.size());

        // Sweep instructions in code region (file offset 0x20000-0x180000)
        AddressSpace space = currentProgram.getAddressFactory().getDefaultAddressSpace();
        Address codeStart = space.getAddress(FILE_APP_START);
        Address codeEnd = space.getAddress(FILE_APP_END);

        InstructionIterator instrIter = currentProgram.getListing().getInstructions(codeStart, true);
        Map<Long, List<Long>> calibRefs = new HashMap<>();  // calib_file_offset -> [code_refs]

        int instrCount = 0;
        while (instrIter.hasNext() && !monitor.isCancelled()) {
            Instruction instr = instrIter.next();
            Address instrAddr = instr.getAddress();
            long addr = instrAddr.getOffset();
            if (addr >= FILE_APP_END) break;
            instrCount++;

            // Check each operand for references into calibration region (file offsets)
            for (int i = 0; i < instr.getNumOperands(); i++) {
                try {
                    Object[] ops = instr.getOpObjects(i);
                    for (Object op : ops) {
                        if (op instanceof Scalar) {
                            Scalar s = (Scalar) op;
                            long val = s.getUnsignedValue();
                            // Check file offset range for app software region
                            if (FILE_APP_START <= val && val < FILE_APP_END) {
                                calibRefs.computeIfAbsent(val, k -> new ArrayList<>()).add(addr);
                            }
                        } else if (op instanceof Address) {
                            Address a = (Address) op;
                            long val = a.getOffset();
                            if (FILE_APP_START <= val && val < FILE_APP_END) {
                                calibRefs.computeIfAbsent(val, k -> new ArrayList<>()).add(addr);
                            }
                        }
                    }
                } catch (Exception e) {
                    // ignore
                }
            }
        }

        println("Instructions scanned: " + instrCount);
        println("Unique calibration addresses referenced: " + calibRefs.size());

        // Filter known maps
        Map<Long, List<Long>> newRefs = new HashMap<>();
        for (Map.Entry<Long, List<Long>> entry : calibRefs.entrySet()) {
            if (!knownAddresses.contains(entry.getKey())) {
                newRefs.put(entry.getKey(), entry.getValue());
            }
        }

        println("New (not in scan_mpc.json): " + newRefs.size());

        // Validate and process each discovered pointer
        List<Map<String, Object>> results = new ArrayList<>();
        int validated = 0;

        Memory memory = currentProgram.getMemory();

        for (Map.Entry<Long, List<Long>> entry : newRefs.entrySet()) {
            long calibAddr = entry.getKey();
            List<Long> codeRefs = entry.getValue();

            // Read data at calibration address (file offset)
            byte[] data = new byte[256];
            try {
                memory.getBytes(space.getAddress(calibAddr), data);
            } catch (Exception e) {
                continue;
            }

            // Classify structure type
            String structType = classifyStructure(data);
            if ("UNKNOWN".equals(structType) || "EMPTY".equals(structType)) {
                continue;
            }

            // Determine inferred dimensions
            String dimensions = inferDimensions(structType, data);

            // Find calling function and decompile
            String decompiledContext = "";
            for (long codeRef : codeRefs) {
                Function func = currentProgram.getListing().getFunctionContaining(space.getAddress(codeRef));
                if (func != null) {
                    decompiledContext = decompileFunction(func);
                    break;
                }
            }

            // Categorize by context
            String category = categorizeByContext(decompiledContext, structType);

            Map<String, Object> result = new HashMap<>();
            result.put("calib_addr", "0x" + Long.toHexString(calibAddr).toUpperCase());
            result.put("code_refs", codeRefs.stream().map(r -> "0x" + Long.toHexString(r).toUpperCase()).toArray());
            result.put("struct_type", structType);
            result.put("dimensions", dimensions);
            result.put("category", category);
            result.put("decompiled_context", decompiledContext.length() > 500 ? decompiledContext.substring(0, 500) + "..." : decompiledContext);
            result.put("first_bytes_hex", bytesToHex(data, 32));

            results.add(result);
            validated++;

            if (validated >= 5000) {
                println("Hit 5000 validated limit, stopping.");
                break;
            }
        }

        println("Validated new maps: " + validated);

        // Write results to JSON
        String outputPath = "/home/strixhalo/.hermes/cache/scratch/edc17cp09-ews-delete/ghidra_sweep_user_bin.json";
        try (FileWriter fw = new FileWriter(outputPath)) {
            fw.write(toJson(results));
        }
        println("Results written to: " + outputPath);
    }

    void loadKnownAddresses() {
        String jsonPath = "/home/strixhalo/.hermes/cache/scratch/edc17cp09-ews-delete/scan_mpc.json";
        File f = new File(jsonPath);
        if (!f.exists()) return;
        try (FileReader fr = new FileReader(f)) {
            // Simple JSON parsing for scan_mpc.json format
            String content = new String(java.nio.file.Files.readAllBytes(f.toPath()));
            // Extract addresses from JSON - looking for "address" fields
            java.util.regex.Pattern p = java.util.regex.Pattern.compile("\"address\"\\s*:\\s*(\\d+)");
            java.util.regex.Matcher m = p.matcher(content);
            while (m.find()) {
                knownAddresses.add(Long.parseLong(m.group(1)));
            }
        } catch (Exception e) {
            println("Warning: Could not load scan_mpc.json: " + e.getMessage());
        }
    }

    String classifyStructure(byte[] data) {
        // Check for all zeros or all FF
        boolean allZero = true, allFF = true, allC3 = true;
        for (int i = 0; i < Math.min(32, data.length); i++) {
            if (data[i] != 0) allZero = false;
            if (data[i] != (byte)0xFF) allFF = false;
            if (data[i] != (byte)0xC3) allC3 = false;
        }
        if (allZero || allFF || allC3) return "EMPTY";

        // Check for 1D scalar (single non-zero word, rest constant)
        Set<Integer> restVals = new HashSet<>();
        for (int i = 2; i < Math.min(32, data.length); i++) {
            restVals.add(data[i] & 0xFF);
        }
        if (restVals.size() <= 2 && (data[0] != 0 || data[1] != 0)) {
            return "SCALAR_1D";
        }

        // Check for DTC mask array
        int zeroCount = 0;
        for (int i = 0; i < 32; i += 2) {
            if (i + 1 < data.length && data[i] == 0 && data[i+1] == 0) zeroCount++;
        }
        if (8 <= zeroCount && zeroCount <= 14) return "DTC_MASK";

        // Check for 2D map header (axis count bytes followed by data)
        int axisCount = data[0] & 0xFF;
        if (2 <= axisCount && axisCount <= 32) {
            boolean monotonic = true;
            for (int i = 1; i < Math.min(axisCount, 8); i++) {
                int val = data[i] & 0xFF;
                int prev = data[i-1] & 0xFF;
                if (val <= prev && val != 0) {
                    monotonic = false;
                    break;
                }
            }
            if (monotonic) return "2D_MAP_WITH_AXIS";
        }

        // Check for curve
        if (2 <= axisCount && axisCount <= 16) {
            return "CURVE";
        }

        return "UNKNOWN";
    }

    String inferDimensions(String structType, byte[] data) {
        if ("SCALAR_1D".equals(structType)) return "1x1 (2 bytes)";
        if ("DTC_MASK".equals(structType)) return "N x 2 bytes (mask array)";
        if ("2D_MAP_WITH_AXIS".equals(structType)) {
            int rows = data[0] & 0xFF;
            int cols = 1;
            if (rows + 1 < data.length) cols = data[rows + 1] & 0xFF;
            if (cols < 2 || cols > 32) cols = 1;
            return rows + " x " + cols;
        }
        if ("CURVE".equals(structType)) {
            int pts = data[0] & 0xFF;
            return pts + " x 1 (curve)";
        }
        return "unknown";
    }

    // Decompilation removed for headless compatibility
    String decompileFunction(Function func) {
        return "[decompilation not available in headless mode]";
    }

    String categorizeByContext(String context, String structType) {
        if (context == null) context = "";
        String ctxLower = context.toLowerCase();
        if (ctxLower.contains("ews") || ctxLower.contains("wegfahr") || ctxLower.contains("immo"))
            return "EWS/Immobilizer";
        if (ctxLower.contains("dfes") || ctxLower.contains("dtc") || ctxLower.contains("error"))
            return "DTC/Error";
        if (ctxLower.contains("torque") || ctxLower.contains("drehmoment") || ctxLower.contains("begrenzung"))
            return "Torque/Limiter";
        if (ctxLower.contains("rail") || ctxLower.contains("druck") || ctxLower.contains("pressure"))
            return "RailPressure";
        if (ctxLower.contains("boost") || ctxLower.contains("lade") || ctxLower.contains("turbo"))
            return "Boost/VNT";
        if (ctxLower.contains("inject") || ctxLower.contains("einspritz") || ctxLower.contains("injcrv"))
            return "Injection";
        if (ctxLower.contains("egr") || ctxLower.contains("dpf") || ctxLower.contains("regener"))
            return "Emissions";
        if (ctxLower.contains("accped") || ctxLower.contains("fahrer") || ctxLower.contains("pedal"))
            return "DriversWish";
        if ("DTC_MASK".equals(structType)) return "DTC/Error";
        if ("SCALAR_1D".equals(structType)) return "Scalar/Config";
        return "Uncategorized";
    }

    String bytesToHex(byte[] data, int length) {
        StringBuilder sb = new StringBuilder();
        int n = Math.min(length, data.length);
        for (int i = 0; i < n; i++) {
            if (i > 0) sb.append(" ");
            sb.append(String.format("%02x", data[i] & 0xFF));
        }
        return sb.toString();
    }

    String toJson(List<Map<String, Object>> results) {
        StringBuilder sb = new StringBuilder();
        sb.append("[\n");
        for (int i = 0; i < results.size(); i++) {
            Map<String, Object> r = results.get(i);
            sb.append("  {\n");
            sb.append("    \"calib_addr\": \"").append(r.get("calib_addr")).append("\",\n");
            sb.append("    \"code_refs\": [");
            Object[] refs = (Object[]) r.get("code_refs");
            for (int j = 0; j < refs.length; j++) {
                if (j > 0) sb.append(", ");
                sb.append("\"").append(refs[j]).append("\"");
            }
            sb.append("],\n");
            sb.append("    \"struct_type\": \"").append(r.get("struct_type")).append("\",\n");
            sb.append("    \"dimensions\": \"").append(r.get("dimensions")).append("\",\n");
            sb.append("    \"category\": \"").append(r.get("category")).append("\",\n");
            sb.append("    \"decompiled_context\": \"").append(escapeJson((String)r.get("decompiled_context"))).append("\",\n");
            sb.append("    \"first_bytes_hex\": \"").append(r.get("first_bytes_hex")).append("\"\n");
            sb.append("  }");
            if (i < results.size() - 1) sb.append(",");
            sb.append("\n");
        }
        sb.append("]");
        return sb.toString();
    }

    String escapeJson(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t");
    }
}
