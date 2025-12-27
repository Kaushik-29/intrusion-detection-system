import { useEffect, useState } from "react";
import { Activity, AlertTriangle, Wifi, WifiOff } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import SummaryCards from "@/components/SummaryCards";
import TrafficChart from "@/components/TrafficChart";
import FlowTable from "@/components/FlowTable";

const API_BASE = "http://localhost:5000/api";

interface LiveFlow {
  src_ip: string;
  dst_ip: string;
  src_port: number;
  dst_port: number;
  protocol: number;
  in_bytes: number;
  out_bytes: number;
  in_pkts: number;
  out_pkts: number;
  duration_ms: number;
  prediction: number;
  label: string;
  timestamp: string;
}

interface LiveResponse {
  status: string;
  timestamp: string;
  statistics: {
    totalFlows: number;
    attackCount: number;
    normalCount: number;
    bufferedPackets: number;
  };
  flows: LiveFlow[];
  attackFlows: LiveFlow[];
}

export const LiveMode = () => {
  const [isRunning, setIsRunning] = useState(false);
  const [isLoading, setIsLoading] = useState(false);
  const [liveData, setLiveData] = useState<LiveResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [lastUpdate, setLastUpdate] = useState<Date | null>(null);

  // Start live capture
  const handleStart = async () => {
    setIsLoading(true);
    setError(null);
    try {
      const response = await fetch(`${API_BASE}/live/start`, { method: "POST" });
      if (!response.ok) {
        throw new Error("Failed to start live capture");
      }
      setIsRunning(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Error starting live capture");
      console.error("Start error:", err);
    } finally {
      setIsLoading(false);
    }
  };

  // Stop live capture
  const handleStop = async () => {
    setIsLoading(true);
    setError(null);
    try {
      const response = await fetch(`${API_BASE}/live/stop`, { method: "POST" });
      if (!response.ok) {
        throw new Error("Failed to stop live capture");
      }
      setIsRunning(false);
      setLiveData(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Error stopping live capture");
      console.error("Stop error:", err);
    } finally {
      setIsLoading(false);
    }
  };

  // Poll live predictions
  useEffect(() => {
    if (!isRunning) return;

    const pollInterval = setInterval(async () => {
      try {
        const response = await fetch(`${API_BASE}/live`);
        if (!response.ok) {
          throw new Error("Failed to fetch live data");
        }
        const data = await response.json();
        setLiveData(data);
        setLastUpdate(new Date());
      } catch (err) {
        console.error("Poll error:", err);
      }
    }, 3000); // Poll every 3 seconds

    return () => clearInterval(pollInterval);
  }, [isRunning]);

  // Prepare data for components
  const analysisResults = liveData ? {
    totalFlows: liveData.statistics.totalFlows,
    attackCount: liveData.statistics.attackCount,
    normalCount: liveData.statistics.normalCount,
    flows: liveData.flows.map((f, i) => ({
      id: i + 1,
      srcPort: f.src_port,
      dstPort: f.dst_port,
      protocol: f.protocol,
      l7Proto: 6, // TCP/UDP
      inBytes: f.in_bytes,
      outBytes: f.out_bytes,
      inPackets: f.in_pkts,
      outPackets: f.out_pkts,
      tcpFlags: 0,
      flowDurationMs: f.duration_ms,
      prediction: f.label === "Attack" ? 1 : 0,
      srcIp: f.src_ip,
      dstIp: f.dst_ip
    }))
  } : null;

  return (
    <div className="space-y-6">
      {/* Live Mode Header */}
      <div className="card-elevated p-6 bg-gradient-to-r from-orange-500/5 to-red-500/5 border border-orange-500/30">
        <div className="flex items-center justify-between gap-4">
          <div className="flex items-center gap-4">
            {isRunning ? (
              <div className="p-3 rounded-lg bg-green-500/20 border border-green-500/50">
                <Wifi className="w-6 h-6 text-green-500 animate-pulse" />
              </div>
            ) : (
              <div className="p-3 rounded-lg bg-gray-500/20 border border-gray-500/50">
                <WifiOff className="w-6 h-6 text-gray-500" />
              </div>
            )}
            <div>
              <h3 className="text-lg font-semibold text-foreground">Live Packet Capture</h3>
              <p className="text-sm text-muted-foreground">
                {isRunning ? (
                  <span className="text-green-600">● Active - Real-time threat detection running</span>
                ) : (
                  <span>Inactive - Click start to begin capturing traffic</span>
                )}
              </p>
            </div>
          </div>

          <div className="flex gap-3">
            <Button
              onClick={handleStart}
              disabled={isRunning || isLoading}
              className="bg-green-600 hover:bg-green-700"
            >
              <Activity className="w-4 h-4 mr-2" />
              Start Capture
            </Button>
            <Button
              onClick={handleStop}
              disabled={!isRunning || isLoading}
              variant="destructive"
            >
              <AlertTriangle className="w-4 h-4 mr-2" />
              Stop Capture
            </Button>
          </div>
        </div>

        {error && (
          <div className="mt-4 p-3 bg-red-500/10 border border-red-500/30 rounded-lg text-sm text-red-600">
            ⚠️ {error}
          </div>
        )}

        {lastUpdate && (
          <div className="mt-3 text-xs text-muted-foreground">
            Last updated: {lastUpdate.toLocaleTimeString()}
          </div>
        )}
      </div>

      {/* Live Data Display */}
      {isRunning && analysisResults && (
        <>
          {/* Summary Cards */}
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
            <Card className="card-elevated p-4 bg-gradient-to-br from-blue-500/5 to-blue-500/10 border-blue-500/20">
              <div className="text-sm text-muted-foreground mb-1">Total Flows</div>
              <div className="text-3xl font-bold text-foreground">
                {analysisResults.totalFlows}
              </div>
            </Card>

            <Card className="card-elevated p-4 bg-gradient-to-br from-red-500/5 to-red-500/10 border-red-500/20">
              <div className="text-sm text-muted-foreground mb-1">Attacks Detected</div>
              <div className="text-3xl font-bold text-red-600">
                {analysisResults.attackCount}
              </div>
            </Card>

            <Card className="card-elevated p-4 bg-gradient-to-br from-green-500/5 to-green-500/10 border-green-500/20">
              <div className="text-sm text-muted-foreground mb-1">Normal Flows</div>
              <div className="text-3xl font-bold text-green-600">
                {analysisResults.normalCount}
              </div>
            </Card>

            <Card className="card-elevated p-4 bg-gradient-to-br from-purple-500/5 to-purple-500/10 border-purple-500/20">
              <div className="text-sm text-muted-foreground mb-1">Buffered Packets</div>
              <div className="text-3xl font-bold text-purple-600">
                {liveData?.statistics.bufferedPackets || 0}
              </div>
            </Card>
          </div>

          {/* Flow Table */}
          <Card className="card-elevated p-6">
            <h3 className="text-lg font-semibold text-foreground mb-4">
              Recent Flows ({analysisResults.flows.length})
            </h3>
            <FlowTable flows={analysisResults.flows.slice(0, 100)} />
          </Card>
        </>
      )}

      {isRunning && !analysisResults && (
        <div className="card-elevated p-8 text-center">
          <Activity className="w-12 h-12 text-blue-500 mx-auto mb-4 animate-pulse" />
          <p className="text-muted-foreground">Waiting for flows to be detected...</p>
          <p className="text-xs text-muted-foreground mt-2">
            Flows are aggregated every 5 seconds
          </p>
        </div>
      )}

      {!isRunning && (
        <div className="card-elevated p-8 text-center">
          <WifiOff className="w-12 h-12 text-gray-400 mx-auto mb-4" />
          <p className="text-muted-foreground">Live capture is not running</p>
          <p className="text-xs text-muted-foreground mt-2">
            Click "Start Capture" to begin monitoring network traffic
          </p>
        </div>
      )}
    </div>
  );
};

export default LiveMode;
