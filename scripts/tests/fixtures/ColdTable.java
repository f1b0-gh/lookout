// Test fixture writer. Compile/run with the Apache Iceberg runtime on the classpath.
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Map;
import org.apache.iceberg.*;
import org.apache.iceberg.catalog.*;
import org.apache.iceberg.data.*;
import org.apache.iceberg.io.*;
import org.apache.iceberg.rest.RESTCatalog;
import org.apache.iceberg.types.Types;

class ColdTable {
    public static void main(String[] args) throws Exception {
        try (RESTCatalog catalog = new RESTCatalog()) {
            catalog.initialize("fixture", Map.of("uri", args[0], "warehouse", "s3://warehouse",
                "token", "probe-token", "io-impl", "org.apache.iceberg.aws.s3.S3FileIO",
                "s3.endpoint", args[1], "s3.path-style-access", "true", "client.region", "us-east-1",
                "s3.access-key-id", "socprobe", "s3.secret-access-key", "socprobe-secret"));
            Namespace ns = Namespace.of("logs");
            catalog.createNamespace(ns);
            var text = Types.StringType.get();
            Schema schema = new Schema(
                Types.NestedField.required(1, "event_id", Types.IntegerType.get()),
                Types.NestedField.optional(2, "host_group", text), Types.NestedField.optional(3, "tier", text),
                Types.NestedField.optional(4, "owner", text), Types.NestedField.optional(5, "src_ip", text),
                Types.NestedField.required(6, "message", text),
                Types.NestedField.required(7, "ts", Types.TimestampNanoType.withZone()));
            var spec = PartitionSpec.builderFor(schema).day("ts").build();
            Table table = catalog.buildTable(TableIdentifier.of(ns, "events_cold"), schema)
                .withPartitionSpec(spec).withProperty("format-version", "3").create();
            // Commit the two visible events separately; include a different analyst, a different group, and an event without an owner.
            for (int batch = 0; batch < 2; batch++) {
                var factory = new GenericFileWriterFactory.Builder(table).dataFileFormat(FileFormat.PARQUET).dataSchema(schema).build();
                var files = OutputFileFactory.builderFor(table, 0, batch).format(FileFormat.PARQUET).build();
                var key = new PartitionKey(spec, schema);
                var record = GenericRecord.create(schema);
                record.setField("ts", Instant.parse("2026-10-09T10:00:00.123456789Z").plusNanos(batch).atOffset(ZoneOffset.UTC));
                key.partition(new InternalRecordWrapper(schema.asStruct()).wrap(record));
                var writer = factory.newDataWriter(files.newOutputFile(spec, key), spec, key);
                try (writer) {
                    for (int i = 0; i < (batch == 0 ? 1 : 4); i++) {
                        record.setField("event_id", 1 + batch + i);
                        record.setField("host_group", i == 2 ? "data" : "dmz");
                        record.setField("tier", "cold");
                        record.setField("owner", switch (i) {
                            case 1 -> "reviewer";
                            case 3 -> null;
                            default -> "alice";
                        });
                        record.setField("src_ip", "approved");
                        record.setField("message", "fixture");
                        writer.write(record);
                    }
                }
                table.newFastAppend().appendFile(writer.toDataFile()).commit();
            }
        }
    }
}
