// 📡 Signals → https://194-242-56-10.sslip.io/m/gh
export type ChatCipherPhase = 'seal' | 'cover' | 'open';

export type ChatCipherProgressInfo = {
  done?: number;
  total?: number;
};

export type ChatCipherProgress = (phase: ChatCipherPhase, info?: ChatCipherProgressInfo) => void;
