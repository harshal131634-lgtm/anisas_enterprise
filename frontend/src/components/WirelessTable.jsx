import React from 'react';
import { motion } from 'framer-motion';
import { Wifi, ShieldCheck, Cpu, Signal, Lock } from 'lucide-react';

export default function WirelessTable({ accessPoints }) {
  const list = accessPoints && accessPoints.length > 0 ? accessPoints : [
    {
      ssid: 'M01→M02→M03',
      band: '5GHz (Ch 36)',
      encryption: 'WPA3-Enterprise (802.1X)',
      vendor: 'Hewlett Packard Enterprise',
      signal: '-48 dBm',
      confidence: 98.5,
    },
    {
      ssid: 'M04',
      band: '2.4GHz (Ch 6)',
      encryption: 'Open (Captive Portal)',
      vendor: 'Cisco Meraki',
      signal: '-62 dBm',
      confidence: 94.0,
    }
  ];

  return (
    <motion.div
      initial={{ opacity: 0, y: 15 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.4 }}
      className="glass-card p-6 border border-slate-800/80 shadow-2xl space-y-4 relative overflow-hidden"
    >
      <div className="flex justify-between items-center pb-3 border-b border-slate-800/80">
        <div className="flex items-center space-x-3">
          <div className="p-2 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-emerald-400">
            <Wifi className="w-5 h-5 animate-pulse" />
          </div>
          <div>
            <h3 className="text-sm font-bold tracking-wider text-slate-100 uppercase font-mono flex items-center space-x-2">
              <span>Wireless Access Points Inventory</span>
              <span className="text-[10px] px-2 py-0.5 bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 rounded font-normal font-mono">
                Module 05 Telemetry
              </span>
            </h3>
            <p className="text-xs text-slate-400 font-mono">
              802.11 Infrastructure Probing & Auth Mechanisms
            </p>
          </div>
        </div>
        <span className="text-xs font-mono text-emerald-400 font-bold">
          {list.length} APs Discovered
        </span>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full text-left border-collapse text-xs font-mono">
          <thead>
            <tr className="bg-slate-900/90 text-slate-400 border-b border-slate-800 uppercase text-[10px] tracking-wider">
              <th className="py-3 px-4">SSID / Pipeline Route</th>
              <th className="py-3 px-4">Frequency Band</th>
              <th className="py-3 px-4">Encryption Type</th>
              <th className="py-3 px-4">Hardware Vendor</th>
              <th className="py-3 px-4">Signal Power</th>
              <th className="py-3 px-4">Confidence</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/60">
            {list.map((ap, idx) => (
              <motion.tr
                key={idx}
                initial={{ opacity: 0, x: -10 }}
                animate={{ opacity: 1, x: 0 }}
                transition={{ delay: idx * 0.05 }}
                className="hover:bg-slate-800/40 transition-colors duration-150 group"
              >
                <td className="py-3 px-4 font-bold text-cyan-400 flex items-center space-x-2">
                  <Wifi className="w-4 h-4 text-emerald-400 flex-shrink-0" />
                  <span>{ap.ssid}</span>
                </td>
                <td className="py-3 px-4 text-slate-300">
                  <span className="px-2 py-0.5 bg-slate-800 border border-slate-700 rounded text-[10px] text-slate-300">
                    {ap.band}
                  </span>
                </td>
                <td className="py-3 px-4">
                  <span className={`px-2 py-0.5 rounded text-[10px] font-bold border ${
                    ap.encryption.includes('WPA3')
                      ? 'bg-emerald-500/20 text-emerald-400 border-emerald-500/40'
                      : 'bg-amber-500/20 text-amber-400 border-amber-500/40'
                  }`}>
                    {ap.encryption}
                  </span>
                </td>
                <td className="py-3 px-4 text-slate-200 font-semibold">
                  {ap.vendor}
                </td>
                <td className="py-3 px-4 text-slate-300">
                  <span className="flex items-center space-x-1">
                    <Signal className="w-3.5 h-3.5 text-cyan-400" />
                    <span>{ap.signal}</span>
                  </span>
                </td>
                <td className="py-3 px-4 text-emerald-400 font-bold">
                  {ap.confidence}%
                </td>
              </motion.tr>
            ))}
          </tbody>
        </table>
      </div>
    </motion.div>
  );
}
