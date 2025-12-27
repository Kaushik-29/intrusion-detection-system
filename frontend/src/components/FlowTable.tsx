import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Badge } from "@/components/ui/badge";
import { ScrollArea } from "@/components/ui/scroll-area";

interface Flow {
  id: number;
  srcPort: number;
  dstPort: number;
  protocol: string;
  l7Proto: number;
  inBytes: number;
  outBytes: number;
  inPackets: number;
  outPackets: number;
  tcpFlags: number;
  duration: string;
  flowDurationMs: number;
  prediction: string;
}

interface FlowTableProps {
  flows: Flow[];
}

const FlowTable = ({ flows }: FlowTableProps) => {
  return (
    <div className="card-elevated p-6">
      <h3 className="text-lg font-semibold text-foreground mb-4">
        Network Flow Details
      </h3>
      <ScrollArea className="h-[600px] w-full rounded-md border">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead className="w-12">ID</TableHead>
              <TableHead>L4_SRC_PORT</TableHead>
              <TableHead>L4_DST_PORT</TableHead>
              <TableHead>PROTOCOL</TableHead>
              <TableHead>L7_PROTO</TableHead>
              <TableHead>IN_BYTES</TableHead>
              <TableHead>OUT_BYTES</TableHead>
              <TableHead>IN_PKTS</TableHead>
              <TableHead>OUT_PKTS</TableHead>
              <TableHead>TCP_FLAGS</TableHead>
              <TableHead>FLOW_DURATION_MILLISECONDS</TableHead>
              <TableHead>Label</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {flows.map((flow) => (
              <TableRow key={flow.id}>
                <TableCell className="font-medium">{flow.id}</TableCell>
                <TableCell>{flow.srcPort}</TableCell>
                <TableCell>{flow.dstPort}</TableCell>
                <TableCell>
                  <Badge variant="outline">{flow.protocol}</Badge>
                </TableCell>
                <TableCell>{flow.l7Proto}</TableCell>
                <TableCell>{flow.inBytes.toLocaleString()}</TableCell>
                <TableCell>{flow.outBytes.toLocaleString()}</TableCell>
                <TableCell>{flow.inPackets}</TableCell>
                <TableCell>{flow.outPackets}</TableCell>
                <TableCell>{flow.tcpFlags}</TableCell>
                <TableCell>{flow.flowDurationMs.toFixed(2)}</TableCell>
                <TableCell>
                  <Badge
                    variant={flow.prediction === "Attack" ? "destructive" : "default"}
                    className={
                      flow.prediction === "Normal"
                        ? "bg-success hover:bg-success/90"
                        : ""
                    }
                  >
                    {flow.prediction}
                  </Badge>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </ScrollArea>
    </div>
  );
};

export default FlowTable;
