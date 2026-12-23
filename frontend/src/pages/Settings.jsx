import React, { useState, useMemo, useEffect } from 'react';
import { User, Shield, Key, Mail, Lock, Save, Loader2, CheckCircle, XCircle, CheckCircle2, Eye, EyeOff, Trash2, Sparkles, ExternalLink } from 'lucide-react';
import { motion, AnimatePresence } from 'framer-motion';
import { useAuth } from '../lib/AuthContext';
import { updatePassword, updateProfile, saveApiKey, getApiKeyStatus, removeApiKey } from '../api/client';

const PASSWORD_RULES = [
  { label: 'At least 8 characters', test: (p) => p.length >= 8 },
  { label: 'One uppercase letter', test: (p) => /[A-Z]/.test(p) },
  { label: 'One lowercase letter', test: (p) => /[a-z]/.test(p) },
  { label: 'One digit', test: (p) => /[0-9]/.test(p) },
  { label: 'One special character', test: (p) => /[!@#$%^&*()_+\-=[\]{};':"\\|,.<>/?~`]/.test(p) },
];

export default function Settings() {
  const [activeTab, setActiveTab] = useState('profile');
  const { user, setUser } = useAuth();

  // Profile State
  const [profileUsername, setProfileUsername] = useState(user?.username || '');
  const [profileEmail, setProfileEmail] = useState(user?.email || '');
  const [profileStatus, setProfileStatus] = useState({ type: '', message: '' });
  const [isSavingProfile, setIsSavingProfile] = useState(false);

  useEffect(() => {
    if (user) {
      setProfileUsername(user.username || '');
      setProfileEmail(user.email || '');
    }
  }, [user]);
  
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [passwordStatus, setPasswordStatus] = useState({ type: '', message: '' });
  const [isUpdating, setIsUpdating] = useState(false);

  // API Key State
  const [geminiKey, setGeminiKey] = useState('');
  const [showKey, setShowKey] = useState(false);
  const [keyConfigured, setKeyConfigured] = useState(false);
  const [keySource, setKeySource] = useState(null);
  const [keyStatus, setKeyStatus] = useState({ type: '', message: '' });
  const [isSavingKey, setIsSavingKey] = useState(false);
  const [isRemovingKey, setIsRemovingKey] = useState(false);
  const [isLoadingKeyStatus, setIsLoadingKeyStatus] = useState(true);

  // Load API key status on mount
  useEffect(() => {
    const loadKeyStatus = async () => {
      try {
        const { data } = await getApiKeyStatus();
        setKeyConfigured(data.configured);
        setKeySource(data.source);
      } catch (err) {
        console.error('Failed to load API key status:', err);
      } finally {
        setIsLoadingKeyStatus(false);
      }
    };
    loadKeyStatus();
  }, []);

  const handleSaveApiKey = async () => {
    if (!geminiKey.trim()) {
      setKeyStatus({ type: 'error', message: 'Please enter an API key.' });
      return;
    }
    setIsSavingKey(true);
    setKeyStatus({ type: '', message: '' });
    try {
      await saveApiKey(geminiKey.trim());
      setKeyStatus({ type: 'success', message: 'Gemini API key saved successfully! AI features are now enabled.' });
      setKeyConfigured(true);
      setKeySource('config');
      setGeminiKey('');
      setShowKey(false);
    } catch (err) {
      setKeyStatus({ type: 'error', message: err.response?.data?.detail || 'Failed to save API key.' });
    } finally {
      setIsSavingKey(false);
    }
  };

  const handleRemoveApiKey = async () => {
    setIsRemovingKey(true);
    setKeyStatus({ type: '', message: '' });
    try {
      const { data } = await removeApiKey();
      setKeyConfigured(data.configured);
      setKeySource(data.configured ? 'environment' : null);
      setKeyStatus({ type: 'success', message: 'API key removed from app config.' });
      setGeminiKey('');
    } catch (err) {
      setKeyStatus({ type: 'error', message: err.response?.data?.detail || 'Failed to remove API key.' });
    } finally {
      setIsRemovingKey(false);
    }
  };

  const passwordValidation = useMemo(() => {
    return PASSWORD_RULES.map((rule) => ({ ...rule, passed: rule.test(newPassword) }));
  }, [newPassword]);

  const isPasswordValid = passwordValidation.every((r) => r.passed);

  const tabs = [
    { id: 'profile', label: 'Profile', icon: User, description: 'Manage your public details' },
    { id: 'security', label: 'Security', icon: Shield, description: 'Update password & 2FA' },
    { id: 'api', label: 'API Keys', icon: Key, description: 'Manage developer access' },
  ];

  const handlePasswordUpdate = async () => {
    if (!currentPassword || !newPassword || !confirmPassword) {
      setPasswordStatus({ type: 'error', message: 'All fields are required.' });
      return;
    }
    if (newPassword !== confirmPassword) {
      setPasswordStatus({ type: 'error', message: 'New passwords do not match.' });
      return;
    }
    if (!isPasswordValid) {
      setPasswordStatus({ type: 'error', message: 'Please meet all password requirements.' });
      return;
    }

    setIsUpdating(true);
    setPasswordStatus({ type: '', message: '' });

    try {
      await updatePassword(currentPassword, newPassword);
      setPasswordStatus({ type: 'success', message: 'Password updated successfully!' });
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
    } catch (error) {
      setPasswordStatus({ 
        type: 'error', 
        message: error.response?.data?.detail || 'Failed to update password.' 
      });
    } finally {
      setIsUpdating(false);
    }
  };

  const handleProfileSave = async () => {
    if (!profileUsername.trim() || !profileEmail.trim()) {
      setProfileStatus({ type: 'error', message: 'Username and email are required.' });
      return;
    }
    setIsSavingProfile(true);
    setProfileStatus({ type: '', message: '' });
    try {
      const { data } = await updateProfile(profileUsername.trim(), profileEmail.trim());
      setUser({ id: data.id, username: data.username, email: data.email });
      setProfileStatus({ type: 'success', message: 'Profile updated successfully!' });
    } catch (error) {
      setProfileStatus({
        type: 'error',
        message: error.response?.data?.detail || 'Failed to update profile.',
      });
    } finally {
      setIsSavingProfile(false);
    }
  };

  const renderTabContent = () => {
    switch (activeTab) {
      case 'profile':
        return (
          <div className="space-y-6">
            <div className="glass-panel p-6">
              <h3 className="text-lg font-bold mb-4 flex items-center gap-2 text-foreground">
                <User className="h-5 w-5 text-primary" />
                Personal Information
              </h3>
              <div className="space-y-4 max-w-md">
                {profileStatus.message && (
                  <div className={`p-3 rounded-lg text-sm flex items-start gap-2 ${
                    profileStatus.type === 'error' ? 'bg-red-500/10 text-red-400 border border-red-500/20' : 'bg-green-500/10 text-green-400 border border-green-500/20'
                  }`}>
                    {profileStatus.type === 'error' ? <XCircle className="h-4 w-4 mt-0.5 shrink-0" /> : <CheckCircle className="h-4 w-4 mt-0.5 shrink-0" />}
                    {profileStatus.message}
                  </div>
                )}
                <div>
                  <label className="block text-sm font-medium text-foreground/60 mb-1">Username</label>
                  <input 
                    type="text" 
                    value={profileUsername}
                    onChange={(e) => setProfileUsername(e.target.value)}
                    className="w-full bg-foreground/5 border border-border rounded-lg px-4 py-2 text-foreground focus:ring-2 focus:ring-primary focus:outline-none transition-all"
                  />
                </div>
                <div>
                  <label className="block text-sm font-medium text-foreground/60 mb-1">Email Address</label>
                  <div className="relative">
                    <Mail className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-foreground/40" />
                    <input 
                      type="email" 
                      value={profileEmail}
                      onChange={(e) => setProfileEmail(e.target.value)}
                      className="w-full bg-foreground/5 border border-border rounded-lg pl-10 pr-4 py-2 text-foreground focus:ring-2 focus:ring-primary focus:outline-none transition-all"
                    />
                  </div>
                </div>
                <button
                  onClick={handleProfileSave}
                  disabled={isSavingProfile}
                  className="flex items-center gap-2 bg-primary/20 text-primary border border-primary/50 px-4 py-2 rounded-lg font-medium hover:bg-primary/30 transition-colors disabled:opacity-50"
                >
                  {isSavingProfile ? <Loader2 className="h-4 w-4 animate-spin" /> : <Save className="h-4 w-4" />}
                  Save Changes
                </button>
              </div>
            </div>
          </div>
        );

      case 'security':
        return (
          <div className="space-y-6">
            <div className="glass-panel p-6">
              <h3 className="text-lg font-bold mb-4 flex items-center gap-2 text-foreground">
                <Lock className="h-5 w-5 text-primary" />
                Change Password
              </h3>
              <div className="space-y-4 max-w-md">
                
                {passwordStatus.message && (
                  <div className={`p-3 rounded-lg text-sm flex items-start gap-2 ${
                    passwordStatus.type === 'error' ? 'bg-red-500/10 text-red-400 border border-red-500/20' : 'bg-green-500/10 text-green-400 border border-green-500/20'
                  }`}>
                    {passwordStatus.type === 'error' ? <XCircle className="h-4 w-4 mt-0.5 shrink-0" /> : <CheckCircle className="h-4 w-4 mt-0.5 shrink-0" />}
                    {passwordStatus.message}
                  </div>
                )}

                <div>
                  <label className="block text-sm font-medium text-foreground/60 mb-1">Current Password</label>
                  <input 
                    type="password" 
                    value={currentPassword}
                    onChange={(e) => setCurrentPassword(e.target.value)}
                    className="w-full bg-foreground/5 border border-border rounded-lg px-4 py-2 text-foreground focus:ring-2 focus:ring-primary focus:outline-none transition-all"
                  />
                </div>
                <div>
                  <label className="block text-sm font-medium text-foreground/60 mb-1">New Password</label>
                  <input 
                    type="password" 
                    value={newPassword}
                    onChange={(e) => setNewPassword(e.target.value)}
                    className="w-full bg-foreground/5 border border-border rounded-lg px-4 py-2 text-foreground focus:ring-2 focus:ring-primary focus:outline-none transition-all"
                  />
                </div>

                {/* Password Requirements */}
                {newPassword.length > 0 && (
                  <motion.div
                    initial={{ opacity: 0, height: 0 }}
                    animate={{ opacity: 1, height: 'auto' }}
                    className="p-3 rounded-xl bg-foreground/5 border border-border space-y-1.5"
                  >
                    <p className="text-[10px] font-bold uppercase tracking-wider text-muted-foreground mb-2">Password Requirements</p>
                    {passwordValidation.map((rule, i) => (
                      <div key={i} className={`flex items-center gap-2 text-xs transition-colors ${rule.passed ? 'text-emerald-500' : 'text-muted-foreground'}`}>
                        {rule.passed ? <CheckCircle2 className="h-3.5 w-3.5 shrink-0" /> : <XCircle className="h-3.5 w-3.5 shrink-0" />}
                        {rule.label}
                      </div>
                    ))}
                  </motion.div>
                )}

                <div>
                  <label className="block text-sm font-medium text-foreground/60 mb-1">Confirm New Password</label>
                  <input 
                    type="password" 
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                    className="w-full bg-foreground/5 border border-border rounded-lg px-4 py-2 text-foreground focus:ring-2 focus:ring-primary focus:outline-none transition-all"
                  />
                </div>
                <button 
                  onClick={handlePasswordUpdate}
                  disabled={isUpdating || (newPassword.length > 0 && !isPasswordValid)}
                  className="flex items-center gap-2 bg-red-500/20 text-red-400 border border-red-500/50 px-4 py-2 rounded-lg font-medium hover:bg-red-500/30 transition-colors disabled:opacity-50 disabled:cursor-not-allowed"
                >
                  {isUpdating ? <Loader2 className="h-4 w-4 animate-spin" /> : <Shield className="h-4 w-4" />}
                  Update Password
                </button>
              </div>
            </div>
          </div>
        );

      case 'api':
        return (
          <div className="space-y-6">
            {/* Gemini API Key Configuration */}
            <div className="glass-panel p-6">
              <div className="flex items-center justify-between mb-6">
                <h3 className="text-lg font-bold flex items-center gap-2 text-foreground">
                  <Sparkles className="h-5 w-5 text-primary" />
                  Gemini AI API Key
                </h3>
                {isLoadingKeyStatus ? (
                  <Loader2 className="h-4 w-4 animate-spin text-muted-foreground" />
                ) : (
                  <span className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-semibold border ${
                    keyConfigured
                      ? 'bg-emerald-500/10 text-emerald-500 border-emerald-500/30'
                      : 'bg-amber-500/10 text-amber-500 border-amber-500/30'
                  }`}>
                    {keyConfigured ? (
                      <><CheckCircle className="h-3 w-3" /> Configured{keySource === 'environment' ? ' (ENV)' : ''}</>
                    ) : (
                      <><XCircle className="h-3 w-3" /> Not Configured</>
                    )}
                  </span>
                )}
              </div>

              <div className="p-4 rounded-xl bg-primary/5 border border-primary/20 mb-6">
                <p className="text-sm text-foreground/80 leading-relaxed">
                  <strong className="text-primary">Required for AI features.</strong> The Gemini API key powers AI Remediation Analysis, AI Port Analysis, and AI SSL/TLS Analysis.
                  Get your free API key from{' '}
                  <a href="https://aistudio.google.com/apikey" target="_blank" rel="noopener noreferrer" className="text-primary hover:underline inline-flex items-center gap-1">
                    Google AI Studio <ExternalLink className="h-3 w-3" />
                  </a>
                </p>
              </div>

              {keyStatus.message && (
                <div className={`p-3 rounded-lg text-sm flex items-start gap-2 mb-4 ${
                  keyStatus.type === 'error' ? 'bg-red-500/10 text-red-400 border border-red-500/20' : 'bg-green-500/10 text-green-400 border border-green-500/20'
                }`}>
                  {keyStatus.type === 'error' ? <XCircle className="h-4 w-4 mt-0.5 shrink-0" /> : <CheckCircle className="h-4 w-4 mt-0.5 shrink-0" />}
                  {keyStatus.message}
                </div>
              )}

              <div className="space-y-4 max-w-lg">
                <div>
                  <label className="block text-sm font-medium text-foreground/60 mb-1">
                    {keyConfigured ? 'Update API Key' : 'Enter API Key'}
                  </label>
                  <div className="relative">
                    <Key className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-foreground/40" />
                    <input
                      type={showKey ? 'text' : 'password'}
                      value={geminiKey}
                      onChange={(e) => setGeminiKey(e.target.value)}
                      placeholder={keyConfigured ? '••••••••••••••••••••••••' : 'AIzaSy...'}
                      className="w-full bg-foreground/5 border border-border rounded-lg pl-10 pr-12 py-2.5 text-foreground font-mono text-sm focus:ring-2 focus:ring-primary focus:outline-none transition-all"
                      onKeyDown={(e) => e.key === 'Enter' && handleSaveApiKey()}
                    />
                    <button
                      type="button"
                      onClick={() => setShowKey(!showKey)}
                      className="absolute right-3 top-1/2 -translate-y-1/2 text-foreground/40 hover:text-foreground transition-colors"
                    >
                      {showKey ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                    </button>
                  </div>
                </div>

                <div className="flex items-center gap-3">
                  <button
                    onClick={handleSaveApiKey}
                    disabled={isSavingKey || !geminiKey.trim()}
                    className="flex items-center gap-2 bg-primary/20 text-primary border border-primary/50 px-4 py-2 rounded-lg font-medium hover:bg-primary/30 transition-colors disabled:opacity-50 disabled:cursor-not-allowed"
                  >
                    {isSavingKey ? <Loader2 className="h-4 w-4 animate-spin" /> : <Save className="h-4 w-4" />}
                    {keyConfigured ? 'Update Key' : 'Save Key'}
                  </button>

                  {keyConfigured && keySource === 'config' && (
                    <button
                      onClick={handleRemoveApiKey}
                      disabled={isRemovingKey}
                      className="flex items-center gap-2 bg-red-500/10 text-red-400 border border-red-500/30 px-4 py-2 rounded-lg font-medium hover:bg-red-500/20 transition-colors disabled:opacity-50 disabled:cursor-not-allowed"
                    >
                      {isRemovingKey ? <Loader2 className="h-4 w-4 animate-spin" /> : <Trash2 className="h-4 w-4" />}
                      Remove Key
                    </button>
                  )}
                </div>
              </div>
            </div>

            {/* Info Card */}
            <div className="glass-panel p-6">
              <h3 className="text-lg font-bold mb-4 flex items-center gap-2 text-foreground">
                <Shield className="h-5 w-5 text-primary" />
                AI-Powered Features
              </h3>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                {[
                  { title: 'AI Remediation', desc: 'Get detailed root-cause analysis and code-level fix suggestions for each vulnerability.' },
                  { title: 'AI Port Analysis', desc: 'Understand open port risks, exploitation methods, and how to secure them.' },
                  { title: 'AI SSL/TLS Audit', desc: 'Receive a security grade and actionable guidance for your SSL/TLS configuration.' },
                ].map((feature) => (
                  <div key={feature.title} className="p-4 rounded-xl bg-foreground/5 border border-border/50">
                    <h4 className="text-sm font-bold text-foreground mb-1">{feature.title}</h4>
                    <p className="text-xs text-muted-foreground leading-relaxed">{feature.desc}</p>
                  </div>
                ))}
              </div>
            </div>
          </div>
        );

      default:
        return null;
    }
  };

  return (
    <div className="h-full flex flex-col md:flex-row gap-6 p-6">
      
      {/* Sidebar Navigation */}
      <div className="w-full md:w-64 flex-shrink-0">
        <div className="glass-panel p-4 h-full sticky top-0">
          <h2 className="text-xl font-bold mb-6 px-2 text-foreground">Settings</h2>
          <nav className="space-y-2">
            {tabs.map((tab) => {
              const isActive = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  onClick={() => setActiveTab(tab.id)}
                  className={`w-full flex items-start gap-3 px-4 py-3 rounded-xl text-left transition-all ${
                    isActive 
                      ? 'bg-foreground/10 border border-border shadow-lg text-foreground' 
                      : 'text-foreground/50 hover:bg-foreground/5 hover:text-foreground'
                  }`}
                >
                  <tab.icon className={`h-5 w-5 mt-0.5 ${isActive ? 'text-primary' : ''}`} />
                  <div>
                    <div className={`text-sm font-medium ${isActive ? 'text-foreground' : ''}`}>
                      {tab.label}
                    </div>
                    <div className="text-xs opacity-70 mt-0.5">
                      {tab.description}
                    </div>
                  </div>
                </button>
              );
            })}
          </nav>
        </div>
      </div>

      {/* Main Content Area */}
      <div className="flex-1 overflow-auto">
        <div className="max-w-4xl">
          <AnimatePresence mode="wait">
            <motion.div
              key={activeTab}
              initial={{ opacity: 0, y: 10 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -10 }}
              transition={{ duration: 0.2 }}
            >
              <div className="mb-6">
                <h1 className="text-2xl font-bold text-foreground">{tabs.find(t => t.id === activeTab)?.label}</h1>
                <p className="text-foreground/60 mt-1">{tabs.find(t => t.id === activeTab)?.description}</p>
              </div>
              
              {renderTabContent()}
              
            </motion.div>
          </AnimatePresence>
        </div>
      </div>

    </div>
  );
}
