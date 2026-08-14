import React from 'react';
import { Wifi, Signal, ArrowRight, Radio, ShieldCheck, Users } from 'lucide-react';

export default function Module5View({ onNavigate }) {
  return (
    <div className="space-y-6 font-mono text-xs">
      
      {/* Module Header */}
      <div className="soc-card p-6 flex flex-col md:flex-row items-start md:items-center justify-between gap-4">
        <div>
          <div className="text-xs text-[#A855F7] font-bold uppercase tracking-wider">
            MODULE 05 • WIRELESS INFRASTRUCTURE INTELLIGENCE & ASSESSMENT
          </div>
          <h1 className="text-2xl font-black text-white tracking-wide mt-1 font-sans">
            Wireless Access Points & Client Inventory
          </h1>
          <p className="text-xs text-slate-400 mt-1 font-sans">
            Analyzes Access Point SSIDs, BSSIDs, Radio Bands (2.4/5/6GHz), Encryption Posture (WPA3/WPA2/Open), ML Client Behavior Clusters, and Educational MAC Filtering Risk.
          </p>
        </div>
        <button
          onClick={() => onNavigate('module6')}
          className="px-5 py-2.5 rounded-xl bg-gradient-to-r from-purple-600 to-indigo-600 hover:from-purple-500 hover:to-indigo-500 text-white font-black text-xs tracking-wider uppercase flex items-center space-x-2 shadow-lg shadow-purple-500/20 transition cursor-pointer shrink-0"
        >
          <span>PASS OUTPUT TO MODULE 06 AI RISK ENGINE</span>
          <ArrowRight className="w-4 h-4" />
        </button>
      </div>

      {/* DISCOVERED WIRELESS ACCESS POINTS INVENTORY */}
      <div className="soc-card p-6 space-y-4">
        <div className="flex items-center justify-between border-b border-[#1E293B] pb-3">
          <h3 className="text-xs font-extrabold text-white uppercase tracking-wider flex items-center space-x-2">
            <Radio className="w-4 h-4 text-[#A855F7]" />
            <span>DISCOVERED WIRELESS ACCESS POINTS INVENTORY</span>
          </h3>
          <span className="text-[11px] text-[#10B981]">802.11 Beacon Fingerprint & OUI</span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-[#1E293B] text-slate-500 uppercase text-[10px]">
                <th className="py-3 px-4">SSID / NETWORK NAME</th>
                <th className="py-3 px-4">BSSID (MAC)</th>
                <th className="py-3 px-4">RADIO BAND & CH</th>
                <th className="py-3 px-4">ENCRYPTION & CIPHER</th>
                <th className="py-3 px-4">SIGNAL (DBM)</th>
                <th className="py-3 px-4">HARDWARE VENDOR</th>
                <th className="py-3 px-4">CONFIDENCE</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1E293B]/60 text-slate-300">
              <tr className="hover:bg-slate-900/50 transition">
                <td className="py-3.5 px-4 font-bold text-[#00F0FF]">Mega-Corp-Secure</td>
                <td className="py-3.5 px-4 text-[#00F0FF] font-mono">00:0B:86:E4:00:1F</td>
                <td className="py-3.5 px-4 text-slate-300">5GHz (Ch 36)</td>
                <td className="py-3.5 px-4">
                  <span className="px-2.5 py-1 rounded bg-[#10B981]/20 text-[#10B981] border border-[#10B981]/40 text-[10px] font-bold">
                    WPA3-Enterprise (802.1X)
                  </span>
                </td>
                <td className="py-3.5 px-4 text-slate-300">-48 dBm</td>
                <td className="py-3.5 px-4 font-bold text-white">Hewlett Packard Enterprise</td>
                <td className="py-3.5 px-4 font-bold text-[#10B981]">98.5%</td>
              </tr>

              <tr className="hover:bg-slate-900/50 transition">
                <td className="py-3.5 px-4 font-bold text-[#00F0FF]">Mega-Guest-Net</td>
                <td className="py-3.5 px-4 text-[#00F0FF] font-mono">00:18:0A:E4:FE:4D</td>
                <td className="py-3.5 px-4 text-slate-300">2.4GHz (Ch 6)</td>
                <td className="py-3.5 px-4">
                  <span className="px-2.5 py-1 rounded bg-[#00F0FF]/20 text-[#00F0FF] border border-[#00F0FF]/40 text-[10px] font-bold">
                    Open (Captive Portal)
                  </span>
                </td>
                <td className="py-3.5 px-4 text-slate-300">-62 dBm</td>
                <td className="py-3.5 px-4 font-bold text-white">Cisco Meraki</td>
                <td className="py-3.5 px-4 font-bold text-[#10B981]">94%</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      {/* WIRELESS CLIENT INTELLIGENCE & ROLE CLASSIFICATION */}
      <div className="soc-card p-6 space-y-4">
        <div className="flex items-center justify-between border-b border-[#1E293B] pb-3">
          <h3 className="text-xs font-extrabold text-white uppercase tracking-wider flex items-center space-x-2">
            <Users className="w-4 h-4 text-[#00F0FF]" />
            <span>WIRELESS CLIENT INTELLIGENCE & ROLE CLASSIFICATION</span>
          </h3>
          <span className="text-[11px] text-[#00F0FF]">ARP & DHCP Lease Analysis</span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div className="soc-card p-4 space-y-2 bg-[#060913]">
            <div className="text-slate-400 text-[11px]">Associated Stations:</div>
            <div className="text-[#00F0FF] font-bold text-xs">14 Active Stations Fingerprinted</div>
            <div className="text-slate-500 text-[10px]">802.11w Protected Management Frames (PMF) Enforced</div>
          </div>

          <div className="soc-card p-4 space-y-2 bg-[#060913]">
            <div className="text-slate-400 text-[11px]">MAC Whitelisting Risk:</div>
            <div className="text-[#10B981] font-bold text-xs">LOW RISK (WPA3-Enterprise 802.1X EAP-TLS)</div>
            <div className="text-slate-500 text-[10px]">Unencrypted BSSID Spoofing Mitigated</div>
          </div>
        </div>
      </div>

    </div>
  );
}
